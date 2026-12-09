package web

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestLocalPanelSessionIsBoundToSocket(t *testing.T) {
	const browserOrigin = "https://boxctl.lan"
	panel, err := NewHandler(Config{PublicOrigin: browserOrigin}, Services{
		Credentials: fakeCredentials{}, SessionSecrets: &memorySecretStore{},
	})
	if err != nil {
		t.Fatal(err)
	}
	local := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panel.ServeHTTP(w, r.WithContext(LocalPanelContext(r.Context(), browserOrigin)))
	})
	const loginPath = "/api/v1/auth/local"
	const sessionPath = "/api/v1/auth/session"
	// Even a loopback TCP request with the client origin cannot initiate a local session.
	headers := map[string]string{"Origin": "http://127.0.0.1"}
	remote := performWithHeaders(panel, http.MethodPost, "http://127.0.0.1"+loginPath, "", nil, nil, "", headers)
	if remote.Code != http.StatusUnauthorized || len(remote.Result().Cookies()) != 0 {
		t.Fatalf("local login over TCP: status %d", remote.Code)
	}
	response := performWithHeaders(local, http.MethodPost, "http://127.0.0.1"+loginPath, "", nil, nil, "", headers)
	var result struct {
		Data struct {
			BrowserOrigin string
			CSRFToken     string
		}
	}
	cookies := response.Result().Cookies()
	if response.Code != http.StatusOK || len(cookies) != 1 || cookies[0].Secure ||
		json.Unmarshal(response.Body.Bytes(), &result) != nil ||
		result.Data.BrowserOrigin != browserOrigin || result.Data.CSRFToken == "" {
		t.Fatalf("local login: status %d, invalid session response", response.Code)
	}
	if got := perform(local, http.MethodGet, sessionPath, "", cookies[0], "").Code; got != http.StatusOK {
		t.Fatalf("socket session: status %d", got)
	}
	if got := perform(panel, http.MethodGet, sessionPath, "", cookies[0], "").Code; got != http.StatusUnauthorized {
		t.Fatalf("socket session accepted over TCP: status %d", got)
	}
	const logoutPath = "/api/v1/auth/logout"
	if got := perform(local, http.MethodPost, logoutPath, "", cookies[0], "").Code; got != http.StatusForbidden {
		t.Fatalf("socket logout without CSRF: status %d", got)
	}
	if got := perform(local, http.MethodPost, logoutPath, "", cookies[0], result.Data.CSRFToken).Code; got != http.StatusOK {
		t.Fatalf("socket logout: status %d", got)
	}
	remoteCookie, _ := login(t, panel)
	if !remoteCookie.Secure {
		t.Fatal("browser session lost the Secure attribute")
	}
	if got := perform(local, http.MethodGet, sessionPath, "", remoteCookie, "").Code; got != http.StatusUnauthorized {
		t.Fatalf("browser session accepted over socket: status %d", got)
	}
}
