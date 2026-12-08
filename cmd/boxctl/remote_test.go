package main

import (
	"bytes"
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
	if err = cred.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	handler, err := web.NewHandler(web.Config{CookieSecure: true}, web.Services{Credentials: cred, SessionSecrets: cred, RuleLists: app.RuleListService{Store: &rulelist.Store{Directory: t.TempDir()}}})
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
	invoke(0, "", "panel", "auth", "session", "--json")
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
