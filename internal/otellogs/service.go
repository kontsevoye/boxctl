// Package otellogs exports the existing redacted journals over OTLP/HTTP.
package otellogs

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kontsevoye/boxctl/internal/eventlog"
	"github.com/kontsevoye/boxctl/internal/state"
	"github.com/kontsevoye/boxctl/internal/web"
)

type config struct {
	web.LogExportSettings
	Token string `json:"token,omitempty"`
}

type Service struct {
	mu           sync.Mutex
	ctx          context.Context
	path         string
	system, core *eventlog.Ring
	cfg          config
	status       web.LogExportStatus
	cancel       context.CancelFunc
	closed       bool
	wg           sync.WaitGroup
}

// A broken optional exporter must never prevent startup of the gateway.
func New(ctx context.Context, path string, system, core *eventlog.Ring) *Service {
	s := &Service{ctx: ctx, path: path, system: system, core: core}
	s.cfg.MinLevel = "info"
	raw, err := (state.Store{Root: filepath.Dir(path)}).Read(filepath.Base(path))
	var c config
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil || json.Unmarshal(raw, &c) != nil || !valid(c):
		s.status.LastError = "invalid_config"
	default:
		s.cfg = c
		s.start()
	}
	return s
}

func valid(c config) bool {
	if severity(c.MinLevel) == 0 || len(c.Token) > 4096 || len(c.Endpoint) > 2048 {
		return false
	}
	for _, r := range c.Token {
		if r < 33 || r > 126 {
			return false
		}
	}
	if c.Endpoint == "" {
		return !c.Enabled && c.Token == ""
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(c.Endpoint, "?#") || strings.HasSuffix(u.Host, ":") || u.Path == "" || u.Path == "/" {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || (u.Scheme == "http" && ip.IsLoopback() && c.Token == "")
}

func (s *Service) Settings() web.LogExportStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view()
}
func (s *Service) view() web.LogExportStatus {
	v := s.status
	v.LogExportSettings = s.cfg.LogExportSettings
	v.HasToken = s.cfg.Token != ""
	return v
}

func (s *Service) Update(u web.LogExportUpdate) (web.LogExportStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty web.LogExportStatus
	if s.closed {
		return empty, web.ErrUnavailable
	}
	if u.Revision != s.cfg.Revision {
		return empty, &web.PublicError{Status: 409, Code: "revision_conflict", Message: "Reload log export settings."}
	}
	c := config{LogExportSettings: u.LogExportSettings, Token: u.Token}
	c.Endpoint = strings.TrimSpace(c.Endpoint)
	// Never forward a stored secret to a replacement endpoint.
	if c.Token == "" && !u.ClearToken && s.cfg.Endpoint == c.Endpoint {
		c.Token = s.cfg.Token
	}
	if !valid(c) || (u.ClearToken && u.Token != "") || (s.cfg.Token != "" && c.Endpoint != s.cfg.Endpoint && c.Token == "" && !u.ClearToken) {
		return empty, &web.PublicError{Status: 400, Code: "invalid_otel", Message: "Check endpoint, severity and credentials."}
	}
	c.Revision++
	raw, err := json.Marshal(c)
	if err != nil {
		return empty, err
	}
	if err = state.WriteFileAtomic(s.path, raw, 0600); err != nil {
		return empty, err
	}
	if s.cancel != nil {
		s.cancel()
	}
	s.cfg = c
	s.status = web.LogExportStatus{}
	s.start()
	return s.view(), nil
}

func (s *Service) Close() {
	s.mu.Lock()
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

type source struct {
	ring   *eventlog.Ring
	cursor uint64
	name   string
}

func (s *Service) start() {
	c := s.cfg
	if !c.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.cancel = cancel
	sources := []source{{s.system, s.system.Cursor(), "manager"}}
	if c.IncludeCore && s.core != nil {
		sources = append(sources, source{s.core, s.core.Cursor(), "core"})
	}
	s.wg.Go(func() {
		client := newClient()
		defer client.CloseIdleConnections()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			for ctx.Err() == nil {
				more := false
				var lost uint64
				var batch []record
				for i := range sources {
					src := &sources[i]
					entries, skipped := src.ring.ReadAfter(src.cursor, 32)
					lost += skipped
					more = more || len(entries) == 32
					for _, entry := range entries {
						src.cursor = entry.Sequence
						if severity(entry.Level) >= severity(c.MinLevel) {
							batch = append(batch, encode(entry, src.name))
						}
					}
				}
				if len(batch) > 0 || lost > 0 {
					sent, reason := send(ctx, client, c, batch)
					s.mu.Lock()
					if ctx.Err() == nil {
						s.status.Sent += sent
						s.status.Dropped += lost + uint64(len(batch)) - sent
						s.status.LastError = reason
					}
					s.mu.Unlock()
					if reason != "" {
						break
					}
				}
				if !more {
					break
				}
			}
		}
	})
}
