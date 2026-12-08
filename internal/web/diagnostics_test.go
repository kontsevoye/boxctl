package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

type testDiagnostics struct{}

func (testDiagnostics) Doctor(context.Context) DoctorDiagnostics {
	return DoctorDiagnostics{Checks: []DiagnosticCheck{{Name: "ip-full", OK: false}}}
}

func (testDiagnostics) Firewall(context.Context) (FirewallDiagnostics, error) {
	return FirewallDiagnostics{Exists: true}, nil
}

func TestRemoteDiagnosticsAuthenticationAndResults(t *testing.T) {
	handler := newTestHandler(t, Services{Credentials: fakeCredentials{}, SessionSecrets: &memorySecretStore{}, Diagnostics: testDiagnostics{}})
	cookie, csrf := login(t, handler)
	for _, test := range []struct{ path, field string }{
		{"/api/v1/diagnostics/doctor", `"name":"ip-full"`},
		{"/api/v1/diagnostics/firewall", `"exists":true`},
	} {
		if got := perform(handler, http.MethodGet, test.path, "", nil, ""); got.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s: %d", test.path, got.Code)
		}
		if got := perform(handler, http.MethodPost, test.path, "{}", cookie, csrf); got.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: %d", test.path, got.Code)
		}
		got := perform(handler, http.MethodGet, test.path, "", cookie, "")
		if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), test.field) || !strings.Contains(got.Body.String(), `"ok":false`) {
			t.Errorf("%s: %d %s", test.path, got.Code, got.Body)
		}
	}
}
