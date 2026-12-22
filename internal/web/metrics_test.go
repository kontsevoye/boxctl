package web

import (
	"net/http"
	"strings"
	"testing"
)

type fakeMetrics struct{ calls int }

func (m *fakeMetrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }
func (m *fakeMetrics) Settings() MetricsSettings                        { return MetricsSettings{Mode: "native"} }
func (m *fakeMetrics) Update(u MetricsUpdate) (MetricsResponse, error) {
	m.calls++
	return MetricsResponse{MetricsSettings: u.MetricsSettings, Token: "once"}, nil
}
func TestMetricsSettingsAuth(t *testing.T) {
	m := new(fakeMetrics)
	h := newTestHandler(t, Services{Credentials: fakeCredentials{}, SessionSecrets: &memorySecretStore{}, Metrics: m})
	const path = "/api/v1/settings/metrics"
	if perform(h, "GET", path, "", nil, "").Code != 401 {
		t.Fatal("anonymous settings")
	}
	cookie, csrf := login(t, h)
	if perform(h, "GET", "/metrics", "", cookie, "").Code != 401 {
		t.Fatal("cookie bypass")
	}
	if perform(h, "PUT", path, "{}", cookie, "").Code != 403 {
		t.Fatal("missing CSRF")
	}
	r := perform(h, "PUT", path, `{"enabled":true,"rotateToken":true}`, cookie, csrf)
	if r.Code != 200 || m.calls != 1 || !strings.Contains(r.Body.String(), "once") {
		t.Fatal(r.Body)
	}
	r = perform(h, "GET", path, "", cookie, "")
	if r.Code != 200 || strings.Contains(r.Body.String(), "once") {
		t.Fatal(r.Body)
	}
}
