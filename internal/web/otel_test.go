package web

import (
	"strings"
	"testing"
)

type fakeLogExport struct{ calls int }

func (f *fakeLogExport) Settings() LogExportStatus { return LogExportStatus{HasToken: true} }
func (f *fakeLogExport) Update(u LogExportUpdate) (LogExportStatus, error) {
	f.calls++
	return f.Settings(), nil
}

func TestLogExportAuth(t *testing.T) {
	f := new(fakeLogExport)
	h := newTestHandler(t, Services{Credentials: fakeCredentials{}, SessionSecrets: &memorySecretStore{}, LogExport: f})
	const path = "/api/v1/settings/otel"
	for _, method := range []string{"GET", "PUT"} {
		if perform(h, method, path, "{}", nil, "").Code != 401 {
			t.Fatal("anonymous settings", method)
		}
	}
	cookie, csrf := login(t, h)
	if perform(h, "PUT", path, "{}", cookie, "").Code != 403 {
		t.Fatal("missing CSRF")
	}
	r := perform(h, "PUT", path, `{"token":"private-test"}`, cookie, csrf)
	if r.Code != 200 || f.calls != 1 || strings.Contains(r.Body.String(), "private-test") {
		t.Fatal(r.Body)
	}
	if r = perform(h, "GET", path, "", cookie, ""); r.Code != 200 || !strings.Contains(r.Body.String(), "hasToken") {
		t.Fatal(r.Body)
	}
}
