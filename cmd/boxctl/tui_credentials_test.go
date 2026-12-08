//go:build darwin || linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kontsevoye/boxctl/internal/app"
	"github.com/kontsevoye/boxctl/internal/panelclient"
	"github.com/kontsevoye/boxctl/internal/paneltui"
	"github.com/kontsevoye/boxctl/internal/web"
)

func TestCredentialFileFormsUnderPTY(t *testing.T) {
	creds, err := app.NewCredentialStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	panel, err := web.NewHandler(web.Config{}, web.Services{Credentials: creds, AdminSetup: creds, SessionSecrets: creds})
	if err != nil {
		t.Fatal(err)
	}
	type deletion struct{ ID, Password string }
	deletes := make(chan deletion, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/api/v1/settings/passkeys" {
			var d deletion
			if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
				t.Error(err)
			}
			if _, err := r.Cookie("boxctl_session"); err != nil || r.Header.Get("X-CSRF-Token") == "" {
				t.Error("passkey removal lost the session or CSRF token")
			}
			deletes <- d
			w.WriteHeader(http.StatusNoContent)
			return
		}
		panel.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "password")
	setPassword := func(value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const initial, fresh, manual = "fixture-initial-secret", "fixture-fresh-secret", "fixture-manual-secret"
	setPassword(initial)
	wait, send, quit := panelTerminal(t, server.URL, path, initial)
	wait("Status   setup.status")
	wait(`"required": true`)
	send("a")
	wait("3 of 3")
	send("/setup.initialize\r\r")
	wait("Form   setup.initialize")
	emptyJSON := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(emptyJSON, nil, 0600); err != nil {
		t.Fatal(err)
	}
	send("\t@" + emptyJSON + "\x13")
	wait("invalid JSON body")
	wait("Form   setup.initialize")
	status, err := creds.AdminSetupStatus(t.Context())
	if err != nil || !status.Required {
		t.Fatal("an empty explicit body changed the administrator store")
	}
	send("\x15")
	send("\x13")
	wait("Password from BOXCTL_PASSWORD_FILE")
	send("setup.initialize\r")
	wait(`"required": false`)
	quit()

	wait, send, quit = panelTerminal(t, server.URL, path, initial, fresh, manual)
	wait("Request failed   status.get") // This fixture supplies authentication services only.
	send("a")
	wait("Actions   ")
	send("/auth.session\r\r")
	wait("administrator")
	setPassword(fresh)
	for _, test := range []struct {
		id, input, review, password string
	}{
		{"file-target", "file-target", "Password from BOXCTL_PASSWORD_FILE", fresh},
		{"manual-target", "manual-target\t" + manual, "[hidden]", manual},
		{"json-target", "\t\t" + `{"id":"json-target","Password":"` + manual + `"}`, "[hidden]", manual},
	} {
		send("a")
		wait("Actions   ")
		send("/\x15passkeys.delete\r\r")
		wait("Form   passkeys.delete")
		send(test.input + "\x13")
		wait("Review   passkeys.delete")
		wait(test.id)
		wait(test.review)
		send("passkeys.delete\r")
		wait("Completed.")
		if got := <-deletes; got.ID != test.id || got.Password != test.password {
			t.Fatal("sent the wrong passkey target or credential")
		}
	}
	quit()

	// The same production handler now has an administrator. A wrong password
	// must retain the login error and never enter public setup.
	t.Setenv("BOXCTL_URL", server.URL)
	t.Setenv("BOXCTL_PASSWORD_FILE", path)
	t.Setenv("BOXCTL_CA_FILE", "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err = paneltui.Run(ctx, strings.NewReader(""), io.Discard)
	var denied *panelclient.HTTPError
	if !errors.As(err, &denied) || denied.Status != http.StatusUnauthorized || denied.Code != "invalid_credentials" {
		t.Fatalf("expected the original invalid_credentials response, got %v", err)
	}
}
