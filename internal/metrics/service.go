// Package metrics collects bounded in-memory telemetry independently of scrapes.
package metrics

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kontsevoye/boxctl/internal/eventlog"
	"github.com/kontsevoye/boxctl/internal/state"
	"github.com/kontsevoye/boxctl/internal/web"
)

type Core interface {
	ProxyGroups(context.Context) ([]web.ProxyGroup, error)
	TestProxyDelay(context.Context, string, string, string, time.Duration) (web.ProxyDelayResult, error)
	StreamConnections(context.Context) (<-chan web.ConnectionStreamSnapshot, error)
}

type config struct {
	web.MetricsSettings
	Hash string `json:"tokenHash"`
}

type Service struct {
	mu        sync.RWMutex
	path      string
	cfg       config
	body      []byte
	bodyEpoch uint64
	closed    bool
	core      Core
	status    web.StatusService
	logs      *eventlog.Ring
	epoch     func() uint64
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func New(ctx context.Context, path string, core Core, status web.StatusService, logs *eventlog.Ring, epoch func() uint64) (*Service, error) {
	m := &Service{path: path, ctx: ctx, core: core, status: status, logs: logs, epoch: epoch}
	m.cfg.MetricsSettings = web.MetricsSettings{Mode: "native", Interval: 600, Timeout: 5, URL: "https://www.gstatic.com/generate_204", ProxyDetails: true, Clients: true, Domains: "off", Limit: 512}
	root, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := root.ReadFile(filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	var stored config
	if json.Unmarshal(raw, &stored) != nil || !valid(stored.MetricsSettings) {
		return nil, errors.New("invalid metrics settings")
	}
	if stored.Enabled {
		if hash, e := hex.DecodeString(stored.Hash); e != nil || len(hash) != sha256.Size {
			return nil, errors.New("invalid metrics token hash")
		}
	}
	m.cfg = stored
	m.start()
	return m, nil
}

func valid(c web.MetricsSettings) bool {
	if c.Mode != "native" && c.Mode != "automatic" && c.Mode != "active" || c.Interval < 30 || c.Interval > 86400 || c.Timeout < 1 || c.Timeout > 15 || c.Limit < 1 || c.Limit > 4096 {
		return false
	}
	if c.Domains != "off" && c.Domains != "registered" && c.Domains != "full" || c.ClientDomains && (!c.Clients || c.Domains == "off") {
		return false
	}
	u, err := url.Parse(c.URL)
	if err != nil || len(c.URL) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return false
	}
	if len(c.AllowedCIDRs) > 1024 {
		return false
	}
	if c.AllowedCIDRs != "" {
		for _, part := range strings.Split(c.AllowedCIDRs, ",") {
			if _, err := netip.ParsePrefix(strings.TrimSpace(part)); err != nil {
				return false
			}
		}
	}
	return true
}

func (m *Service) Settings() web.MetricsSettings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.MetricsSettings
}

func (m *Service) Update(u web.MetricsUpdate) (web.MetricsResponse, error) {
	var result web.MetricsResponse
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return result, web.ErrUnavailable
	}
	if u.Revision != m.cfg.Revision {
		return result, &web.PublicError{Status: 409, Code: "revision_conflict", Message: "Metrics settings changed. Reload the page."}
	}
	u.AllowedCIDRs = strings.TrimSpace(u.AllowedCIDRs)
	if !valid(u.MetricsSettings) {
		return result, &web.PublicError{Status: 400, Code: "invalid_metrics", Message: "Invalid check settings, label limit or network prefix"}
	}
	c := config{MetricsSettings: u.MetricsSettings, Hash: m.cfg.Hash}
	c.Revision++
	if !c.Enabled {
		c.Hash = ""
	} else if u.Rotate || !m.cfg.Enabled {
		var key [32]byte
		if _, err := rand.Read(key[:]); err != nil {
			return result, err
		}
		result.Token = hex.EncodeToString(key[:])
		hash := sha256.Sum256([]byte(result.Token))
		c.Hash = hex.EncodeToString(hash[:])
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return web.MetricsResponse{}, err
	}
	if err = state.WriteFileAtomic(m.path, raw, 0600); err != nil {
		return web.MetricsResponse{}, err
	}
	if m.cancel != nil {
		m.cancel()
	}
	m.cfg = c
	m.body = nil
	m.start()
	result.MetricsSettings = c.MetricsSettings
	return result, nil
}

func (m *Service) start() {
	if !m.cfg.Enabled {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	m.cancel = cancel
	c := m.cfg.MetricsSettings
	m.wg.Go(func() { m.run(ctx, c) })
}
func (m *Service) Close() {
	m.mu.Lock()
	m.closed = true
	m.body = nil
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
}

func allowed(remote, list string) bool {
	if list == "" {
		return true
	}
	addr, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(list, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err == nil && p.Contains(addr.Addr().Unmap()) {
			return true
		}
	}
	return false
}

func (m *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	c, body, epoch := m.cfg, m.body, m.bodyEpoch
	m.mu.RUnlock()
	if !c.Enabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(405)
		return
	}
	if !allowed(r.RemoteAddr, c.AllowedCIDRs) {
		w.WriteHeader(403)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	sum := sha256.Sum256([]byte(token))
	if !ok || subtle.ConstantTimeCompare([]byte(c.Hash), []byte(hex.EncodeToString(sum[:]))) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(401)
		return
	}
	if body == nil || epoch != m.epoch() {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(body)
}
