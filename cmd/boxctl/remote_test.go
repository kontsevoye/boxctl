package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kontsevoye/boxctl/internal/app"
	"github.com/kontsevoye/boxctl/internal/panelclient"
	"github.com/kontsevoye/boxctl/internal/rulelist"
	"github.com/kontsevoye/boxctl/internal/web"
)

// Invoke the shipping main() and process exit path. BOXCTL_TEST_BINARY can
// point at a native release-style build when verifying installation instructions.
func TestPanelProcess(t *testing.T) {
	if os.Getenv("BOXCTL_TEST_CHILD") == "1" {
		os.Args = append([]string{"boxctl"}, os.Args[3:]...)
		main()
		os.Exit(0)
	}
	root := t.TempDir()
	cred, err := app.NewCredentialStore(root)
	if err != nil {
		t.Fatal(err)
	}
	password := "private-fixture-password"
	handler, err := web.NewHandler(web.Config{CookieSecure: true}, web.Services{Credentials: cred, AdminSetup: cred, Passkeys: cred, SessionSecrets: cred, RuleLists: app.RuleListService{Store: &rulelist.Store{Directory: t.TempDir()}}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	ca := filepath.Join(root, "ca.pem")
	pw := filepath.Join(root, "password")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(pw, []byte(password+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BOXCTL_URL", server.URL)
	t.Setenv("BOXCTL_PASSWORD_FILE", pw)
	t.Setenv("BOXCTL_CA_FILE", ca)
	invoke := func(code int, body string, args ...string) []byte {
		t.Helper()
		path := os.Getenv("BOXCTL_TEST_BINARY")
		if path == "" {
			path = os.Args[0]
			args = append([]string{"-test.run=^TestPanelProcess$", "--"}, args...)
		}
		cmd := exec.CommandContext(t.Context(), path, args...)
		cmd.Env = append(os.Environ(), "BOXCTL_TEST_CHILD=1")
		cmd.Stdin = strings.NewReader(body)
		var output, diagnostic bytes.Buffer
		cmd.Stdout = &output
		cmd.Stderr = &diagnostic
		err := cmd.Run()
		if err != nil {
			var status *exec.ExitError
			if !errors.As(err, &status) || status.ExitCode() != code {
				t.Fatalf("expected exit %d: %v %s", code, err, diagnostic.String())
			}
		} else if code != 0 {
			t.Fatalf("expected failure %d", code)
		}
		for _, s := range []string{password, "csrfToken", "boxctl_session"} {
			if strings.Contains(output.String()+diagnostic.String(), s) {
				t.Fatal("credential data in command streams")
			}
		}
		if code != 0 && (output.Len() != 0 || diagnostic.Len() == 0) {
			t.Fatalf("unexpected error streams for %v", args)
		}
		if code == 0 && (!json.Valid(output.Bytes()) || diagnostic.Len() != 0) {
			t.Fatalf("expected one JSON value and empty stderr for %v", args)
		}
		return output.Bytes()
	}
	invoke(2, "", "panel", "backups.export", "--output", "")
	if got := invoke(0, "", "panel", "setup.status"); !bytes.Contains(got, []byte(`"required":true`)) {
		t.Fatal("fresh manager did not require setup")
	}
	invoke(2, "", "panel", "setup.initialize")
	bodyFile := filepath.Join(root, "setup-body")
	pwBody, _ := json.Marshal(map[string]string{"password": password})
	if err = os.WriteFile(bodyFile, pwBody, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(bodyFile, 0644); err != nil {
		t.Fatal(err)
	}
	invoke(1, "", "panel", "setup.initialize", "--body-file", bodyFile, "--confirm")
	if err = os.Chmod(pw, 0400); err != nil {
		t.Fatal(err)
	}
	if got := invoke(0, "", "panel", "setup.initialize", "--confirm"); strings.TrimSpace(string(got)) != `{"required":false}` {
		t.Fatal("protected-file bootstrap failed")
	}
	invoke(1, string(pwBody), "panel", "setup.initialize", "--body-file", "-", "--confirm")
	if err = os.Chmod(pw, 0600); err != nil {
		t.Fatal(err)
	}
	invoke(0, "", "panel", "auth", "session", "--json")
	keyID := []byte{1, 2, 3}
	id := base64.RawURLEncoding.EncodeToString(keyID)
	err = cred.UpdatePasskeys(t.Context(), func(st *web.PasskeyState, _ web.Credential) error {
		st.UserHandle = make([]byte, 32)
		key := web.StoredPasskey{Name: "test-device"}
		key.Credential.ID = keyID
		st.Passkeys = append(st.Passkeys, key)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := invoke(0, "", "panel", "passkeys.list"); !bytes.Contains(got, []byte(id)) {
		t.Fatal("provisioned passkey missing")
	}
	invoke(2, "", "panel", "passkeys.delete", "--id", id)
	invoke(1, "", "panel", "passkeys.delete", "--body-file", bodyFile, "--confirm")

	// Keep the real login session and change the credential file before
	// deletion. The API requires a fresh proof independent of the cookie.
	session, err := panelclient.FromEnv(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(pw, []byte("different-test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = session.Run(t.Context(), "passkeys.delete", panelclient.Input{Confirm: true, Params: map[string]string{"id": id}})
	var denied *panelclient.HTTPError
	if !errors.As(err, &denied) || denied.Status != 403 || denied.Code != "invalid_password" {
		t.Fatal("expected fresh passkey password verification")
	}
	if err = os.WriteFile(pw, []byte(password), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(0, "", "panel", "passkeys.delete", "--id", id, "--confirm")
	if got := invoke(0, "", "panel", "passkeys.list"); bytes.Contains(got, []byte(id)) {
		t.Fatal("passkey still present after delete")
	}
	raw := invoke(0, `{"name":"office","format":"text","content":"example.org"}`, "remote", "rule-lists", "create", "--body-file", "-")
	var doc web.RuleListDocument
	if err = json.Unmarshal(raw, &doc); err != nil || doc.Revision == "" {
		t.Fatal("missing saved revision")
	}
	invoke(2, "", "panel", "rule-lists.delete", "--id", "office", "--revision", doc.Revision)
	invoke(1, "", "panel", "rule-lists.delete", "--id", "office", "--revision", "stale", "--confirm")
	invoke(0, "", "panel", "rule-lists.delete", "--id", "office", "--revision", doc.Revision, "--confirm")
	if err = os.WriteFile(pw, []byte("wrong-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(1, "", "panel", "auth.session")
	if err = os.Chmod(pw, 0644); err != nil {
		t.Fatal(err)
	}
	invoke(1, "", "panel", "auth.session")
}
