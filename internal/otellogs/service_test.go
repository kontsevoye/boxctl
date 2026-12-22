package otellogs

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kontsevoye/boxctl/internal/eventlog"
	"github.com/kontsevoye/boxctl/internal/web"
)

func TestExportAndLocalLogs(t *testing.T) {
	received := make(chan string, 2)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/logs" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong request")
		}
		b, _ := io.ReadAll(r.Body)
		received <- string(b)
		_, _ = io.WriteString(w, `{"partialSuccess":{"rejectedLogRecords":"1"}}`)
	}))
	defer receiver.Close()
	system, core := eventlog.New(3), eventlog.New(2)
	s := New(t.Context(), filepath.Join(t.TempDir(), "otel.json"), system, core)
	defer s.Close()
	var stdout bytes.Buffer
	logger := slog.New(system.JSONHandler(slog.LevelInfo, &stdout)).WithGroup("manager")
	logger.Warn("old record")
	u := web.LogExportUpdate{LogExportSettings: web.LogExportSettings{Enabled: true, MinLevel: "warn", Endpoint: receiver.URL + "/v1/logs", IncludeCore: true}}
	if _, err := s.Update(u); err != nil {
		t.Fatal(err)
	}
	logger.Info("local only")
	logger.Warn("Bearer notpublic", "token", "private-value")
	for _, m := range []string{"overwritten", "core warning", "core error"} {
		core.Append(eventlog.Entry{Message: m, Level: "error", Component: "core.stdout"})
	}
	if !strings.Contains(stdout.String(), "local only") || strings.Contains(stdout.String(), "private-value") || strings.Contains(stdout.String(), "notpublic") || len(system.Snapshot(0, 0)) != 3 {
		t.Fatal(stdout.String())
	}
	select {
	case b := <-received:
		for _, v := range []string{"private-value", "notpublic", "old record", "local only", "overwritten"} {
			if strings.Contains(b, v) {
				t.Fatal(b)
			}
		}
		for _, v := range []string{"core warning", "core error", "[REDACTED]", "service.name", `"severityNumber":13`, `"timeUnixNano":"`} {
			if !strings.Contains(b, v) {
				t.Fatal(b)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no batch")
	}
	for deadline := time.Now().Add(time.Second); s.Settings().Sent == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if v := s.Settings(); v.Sent != 2 || v.Dropped != 2 || v.LastError != "partial_success" {
		t.Fatal(v)
	}
}

func TestSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "otel.json")
	s := New(t.Context(), path, eventlog.New(5), nil)
	defer s.Close()
	if s.Settings().Enabled {
		t.Fatal("enabled by default")
	}
	u := web.LogExportUpdate{LogExportSettings: web.LogExportSettings{MinLevel: "info", Enabled: true}}
	for _, bad := range []string{"", "http://host/v1/logs", "https://user:pass@host/logs", "https://host/logs?secret=1", "https://host:99999/logs", "https://host/logs#fragment"} {
		u.Endpoint = bad
		if _, err := s.Update(u); err == nil {
			t.Fatal(bad)
		}
	}
	u.Endpoint = "https://host/v1/logs"
	u.Token = "sensitive-example"
	v, err := s.Update(u)
	if err != nil || !v.HasToken || v.Revision != 1 {
		t.Fatal(v, err)
	}
	if b, _ := json.Marshal(v); bytes.Contains(b, []byte(u.Token)) {
		t.Fatal("token leaked")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if _, err = s.Update(u); err == nil {
		t.Fatal("stale revision")
	}
	s.Close()
	s2 := New(t.Context(), path, eventlog.New(5), nil)
	defer s2.Close()
	if s2.Settings() != v {
		t.Fatal("restart")
	}
	u.Revision = 1
	u.Token = ""
	u.Endpoint = "https://other/v1/logs"
	if _, err = s2.Update(u); err == nil {
		t.Fatal("token forwarding")
	}
	u.ClearToken = true
	if v, err = s2.Update(u); err != nil || v.HasToken {
		t.Fatal(v, err)
	}
	u.Revision = 2
	if err = os.Mkdir(path+".dir", 0700); err != nil {
		t.Fatal(err)
	}
	s2.path = path + ".dir"
	if _, err = s2.Update(u); err == nil || s2.Settings() != v {
		t.Fatal("failed save changed state")
	}
}

func TestTransport(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer example" {
			t.Error("missing auth")
		}
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(503)
		case 2:
			_, _ = io.WriteString(w, "{}")
		case 3:
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		default:
			t.Error("unexpected retry or redirect")
		}
	}))
	defer server.Close()
	c := config{LogExportSettings: web.LogExportSettings{Endpoint: server.URL + "/v1/logs"}, Token: "example"}
	b := []record{{Number: 9}}
	client := newClient()
	client.Transport = server.Client().Transport
	if n, r := send(t.Context(), client, c, b); n != 1 || r != "" {
		t.Fatal(n, r)
	}
	if n, r := send(t.Context(), client, c, b); n != 0 || r != "HTTP 307" {
		t.Fatal(n, r)
	}
}

func TestBlockedCollectorDoesNotBlockLocalLogsOrReconfiguration(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	}))
	defer receiver.Close()
	defer close(release)
	ring := eventlog.New(10)
	s := New(t.Context(), filepath.Join(t.TempDir(), "otel.json"), ring, nil)
	defer s.Close()
	cfg := web.LogExportSettings{Enabled: true, MinLevel: "info", Endpoint: receiver.URL + "/v1/logs"}
	if _, err := s.Update(web.LogExportUpdate{LogExportSettings: cfg}); err != nil {
		t.Fatal(err)
	}
	ring.Append(eventlog.Entry{Level: "INFO", Message: "start"})
	select {
	case <-started:
	case <-time.After(4 * time.Second):
		t.Fatal("no request")
	}
	done := make(chan error, 1)
	go func() {
		ring.Append(eventlog.Entry{Level: "INFO", Message: "still local"})
		cfg.Enabled = false
		cfg.Revision++
		_, err := s.Update(web.LogExportUpdate{LogExportSettings: cfg})
		s.Close()
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("stuck behind receiver")
	}
	if s.Settings().Enabled || ring.Snapshot(0, 1)[0].Message != "still local" {
		t.Fatal("lost local log or failed to disable")
	}
}
