package metrics

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kontsevoye/boxctl/internal/web"
)

type fakeCore struct{ reads, tests atomic.Int32 }

func (f *fakeCore) Status(context.Context) (web.StatusSnapshot, error) {
	return web.StatusSnapshot{Core: web.CoreHealth{Name: "mihomo", State: "running"}, Traffic: &web.TrafficStats{Connections: 5}}, nil
}
func (f *fakeCore) ProxyGroups(context.Context) ([]web.ProxyGroup, error) {
	f.reads.Add(1)
	return []web.ProxyGroup{{Name: "FAST", Selected: "DE", Options: []web.ProxyOption{{Name: "DE", Provider: "provider"}}}}, nil
}
func (f *fakeCore) StreamConnections(context.Context) (<-chan web.ConnectionStreamSnapshot, error) {
	return nil, web.ErrUnavailable
}
func (f *fakeCore) TestProxyDelay(ctx context.Context, n, p, url string, d time.Duration) (web.ProxyDelayResult, error) {
	if n != "DE" && n != "n" || p != "p" && p != "provider" {
		panic("unexpected check target")
	}
	f.tests.Add(1)
	return web.ProxyDelayResult{DelayMS: 80}, nil
}

func makeService(t *testing.T, path string, f *fakeCore) *Service {
	t.Helper()
	m, err := New(t.Context(), path, f, f, nil, func() uint64 { return 1 })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}
func scrape(m *Service, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.RemoteAddr = "192.0.2.2:4567"
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	return w
}
func waitReady(t *testing.T, m *Service, key string) {
	t.Helper()
	for range 200 {
		r := scrape(m, key)
		if r.Code == 200 && strings.Contains(r.Body.String(), "boxctl_connections_active 5\n") && strings.Contains(r.Header().Get("Content-Type"), "version=0.0.4") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no snapshot")
}

func TestAccessPersistenceAndReadOnlyScrapes(t *testing.T) {
	f := new(fakeCore)
	path := filepath.Join(t.TempDir(), "metrics.json")
	m := makeService(t, path, f)
	if scrape(m, "").Code != 404 || f.reads.Load() != 0 {
		t.Fatal("not disabled")
	}
	u := web.MetricsUpdate{MetricsSettings: m.Settings()}
	u.Enabled = true
	u.AllowedCIDRs = "192.0.2.0/24, ::1/128"
	result, err := m.Update(u)
	if err != nil || len(result.Token) != 64 {
		t.Fatal(err)
	}
	waitReady(t, m, result.Token)
	if _, err = m.Update(u); err == nil {
		t.Fatal("stale revision accepted")
	}
	raw, _ := os.ReadFile(path)
	view, _ := json.Marshal(m.Settings())
	if strings.Contains(string(raw), result.Token) || strings.Contains(string(view), "token") {
		t.Fatal("credential leaked")
	}
	for range 20 {
		if scrape(m, "wrong").Code != 401 || scrape(m, result.Token).Code != 200 {
			t.Fatal("auth")
		}
	}
	if f.reads.Load() != 1 || f.tests.Load() != 0 {
		t.Fatal("scrape triggered core I/O")
	}
	m.Close()
	m = makeService(t, path, f)
	waitReady(t, m, result.Token)
	rotated, err := m.Update(web.MetricsUpdate{MetricsSettings: m.Settings(), Rotate: true})
	if err != nil || scrape(m, result.Token).Code != 401 {
		t.Fatal("rotation", err)
	}
	waitReady(t, m, rotated.Token)
	u.MetricsSettings = m.Settings()
	u.AllowedCIDRs = "127.0.0.1/32"
	if _, err = m.Update(u); err != nil || scrape(m, rotated.Token).Code != 403 {
		t.Fatal("CIDR", err)
	}
	u.MetricsSettings = m.Settings()
	u.Enabled = false
	if _, err = m.Update(u); err != nil || scrape(m, rotated.Token).Code != 404 {
		t.Fatal("disable")
	}
}

func TestSettingsValidationAndAtomicity(t *testing.T) {
	m := makeService(t, filepath.Join(t.TempDir(), "metrics.json"), new(fakeCore))
	old := m.Settings()
	for _, mutate := range []func(*web.MetricsSettings){
		func(c *web.MetricsSettings) { c.Mode = "bad" }, func(c *web.MetricsSettings) { c.Interval = 0 },
		func(c *web.MetricsSettings) { c.Limit = 4097 }, func(c *web.MetricsSettings) { c.Timeout = 16 },
		func(c *web.MetricsSettings) { c.AllowedCIDRs = "0/0" }, func(c *web.MetricsSettings) { c.URL = "https://user:pw@example.org" },
		func(c *web.MetricsSettings) { c.ClientDomains = true },
	} {
		c := old
		mutate(&c)
		if _, err := m.Update(web.MetricsUpdate{MetricsSettings: c}); err == nil {
			t.Fatal("accepted invalid settings", c)
		}
	}
	if err := os.Mkdir(m.path, 0700); err != nil {
		t.Fatal(err)
	}
	u := web.MetricsUpdate{MetricsSettings: old}
	u.Enabled = true
	if r, err := m.Update(u); err == nil || r.Token != "" || m.Settings() != old {
		t.Fatal("failed write changed live state")
	}
}

func TestHistoryFreshnessAndScheduling(t *testing.T) {
	now := time.Now()
	c := newCollector(web.MetricsSettings{Mode: "native", Interval: 60, ProxyDetails: true})
	n := node{"p", "node"}
	o := web.ProxyOption{Name: n.name, Provider: n.provider, History: []web.DelaySample{
		{Time: now.Add(-time.Minute).Format(time.RFC3339Nano), DelayMS: 71}, {Time: now.Format(time.RFC3339Nano), DelayMS: 0},
	}}
	groups := []web.ProxyGroup{{Name: "a", Selected: "node", Options: []web.ProxyOption{o, {Name: "b"}, {Name: "DIRECT", Type: "Direct"}}}, {Name: "b", Options: []web.ProxyOption{o}}}
	if len(c.observe(groups, now)) != 0 {
		t.Fatal("native initiated checks")
	}
	groups[0].Selected = "b"
	c.observe(groups, now)
	p := c.nodes[n]
	if len(c.nodes) != 1 || p.native.good != 1 || p.native.bad != 1 || c.groups["a"].switches != 1 {
		t.Fatal(c.nodes, c.groups)
	}
	body := string(c.render(now, web.StatusSnapshot{}, true, true))
	if !strings.Contains(body, `boxctl_proxy_up{provider="p",proxy="node"} 0`) || strings.Contains(body, "proxy_delay_seconds") {
		t.Fatal(body)
	}
	if strings.Contains(string(c.render(now.Add(2*time.Minute), web.StatusSnapshot{}, true, true)), "boxctl_proxy_up") {
		t.Fatal("stale failure reported as current")
	}
	c.cfg.Mode = "automatic"
	if len(c.observe(groups, now)) != 0 || len(c.observe(groups, now.Add(time.Minute))) != 1 {
		t.Fatal("automatic scheduling")
	}
	c.cfg.Mode = "active"
	if len(c.observe(groups, now)) != 1 {
		t.Fatal("active scheduling")
	}
	p.scheduled = now
	if len(c.observe(groups, now)) != 0 {
		t.Fatal("repeat probe")
	}
	c.observe(nil, now)
	if len(c.nodes) != 0 {
		t.Fatal("removed node retained")
	}
}

func TestObservedTrafficAndErrors(t *testing.T) {
	c := newCollector(web.MetricsSettings{Clients: true, Domains: "registered", ClientDomains: true, Limit: 3})
	c.groups["FAST"] = group{selected: "A\"B\nC"}
	c.dialError("level=warning [TCP] dial FAST (match Match/) src --> hidden.net error: context deadline exceeded")
	rows := []web.Connection{{ID: "id", Host: "cdn.example.co.uk", SourceIP: "192.0.2.1", UploadBytes: 90}}
	c.connections(rows)
	rows[0].UploadBytes += 8
	c.connections(rows)
	c.connections(rows)
	c.add(trafficKey{kind: "extra"}, bytesPair{1, 1})
	body := string(c.render(time.Now(), web.StatusSnapshot{}, true, true))
	if len(c.traffic) != 3 || c.dropped != 1 || strings.Contains(body, "hidden.net") || strings.Contains(body, "cdn.") {
		t.Fatal(body)
	}
	for _, value := range []string{`proxy="A\"B\nC"`, `group="FAST",reason="timeout"} 1`, `value="example.co.uk",client="192.0.2.1",direction="upload"} 8`} {
		if !strings.Contains(body, value) {
			t.Fatal(body)
		}
	}
}

func TestProbeUsesProviderAndSkipsOldEpoch(t *testing.T) {
	f := new(fakeCore)
	m := makeService(t, filepath.Join(t.TempDir(), "metrics.json"), f)
	for _, epoch := range []uint64{1, 2} {
		out := make(chan probeResult, 1)
		m.probe(t.Context(), epoch, m.Settings(), []node{{"p", "n"}}, out)
		r, ok := <-out
		if (epoch == 1) != ok || ok && r.ms != 80 {
			t.Fatal(r)
		}
	}
	if f.tests.Load() != 1 {
		t.Fatal("probed stale generation")
	}
}

func TestScheduledChecksAndRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := new(fakeCore)
		var epoch atomic.Uint64
		m, err := New(t.Context(), filepath.Join(t.TempDir(), "metrics.json"), f, f, nil, epoch.Load)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		u := web.MetricsUpdate{MetricsSettings: m.Settings()}
		u.Enabled = true
		u.Mode = "active"
		u.Interval = 30
		saved, err := m.Update(u)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if f.tests.Load() != 1 {
			t.Fatalf("initial checks %d", f.tests.Load())
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		r := scrape(m, saved.Token)
		if !strings.Contains(r.Body.String(), `boxctl_proxy_delay_seconds{provider="provider",proxy="DE"} 0.08`) {
			t.Fatal(r.Body)
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if f.tests.Load() != 2 {
			t.Fatalf("scheduled checks %d", f.tests.Load())
		}
		epoch.Add(1)
		if scrape(m, saved.Token).Code != 503 {
			t.Fatal("retired generation still visible")
		}
		u.MetricsSettings = m.Settings()
		u.Enabled = false
		if _, err = m.Update(u); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if f.tests.Load() != 2 {
			t.Fatal("checks after disable")
		}
	})
}
