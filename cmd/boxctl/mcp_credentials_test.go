package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kontsevoye/boxctl/internal/app"
	"github.com/kontsevoye/boxctl/internal/web"
)

func TestMCPCredentialTools(t *testing.T) {
	binary := buildMCPBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	dir := t.TempDir()
	store, err := app.NewCredentialStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := web.NewHandler(web.Config{CookieSecure: true}, web.Services{AdminSetup: store, Credentials: store, SessionSecrets: store, Passkeys: store})
	if err != nil {
		t.Fatal(err)
	}
	var logins, writes atomic.Int64
	var stripCSRF atomic.Bool
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/login" {
			logins.Add(1)
		}
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		if stripCSRF.Load() {
			r.Header.Del("X-CSRF-Token")
		}
		handler.ServeHTTP(w, r)
	}))
	defer panel.Close()

	caFile := filepath.Join(dir, "test-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: panel.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(dir, "credential-path-canary")
	password, wrong := rand.Text(), rand.Text()
	setSecret := func(secret string) {
		t.Helper()
		if err := os.WriteFile(secretFile, []byte(secret+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setSecret(password)
	t.Setenv("BOXCTL_URL", strings.Replace(panel.URL, "https:", "HTTPS:", 1))
	t.Setenv("BOXCTL_PASSWORD_FILE", secretFile)
	t.Setenv("BOXCTL_CA_FILE", caFile)

	// Record both directions of the OS pipes and the child process's stderr.
	wire, err := os.CreateTemp(dir, "mcp-transcript-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = wire.Close()
		b, err := os.ReadFile(wire.Name())
		if err != nil || len(b) == 0 || bytes.Contains(b, []byte(password)) || bytes.Contains(b, []byte(wrong)) || bytes.Contains(b, []byte(secretFile)) {
			t.Error("MCP protocol or process diagnostics exposed credential data or its pathname, or could not be checked")
		}
	})
	connect := func(options ...string) (*sdk.ClientSession, error) {
		cmd := exec.CommandContext(ctx, binary, append([]string{"mcp", "stdio"}, options...)...)
		cmd.Stderr = wire
		client := sdk.NewClient(&sdk.Implementation{Name: "credential-test", Version: "test"}, nil)
		return client.Connect(ctx, &sdk.LoggingTransport{Transport: &sdk.CommandTransport{Command: cmd}, Writer: wire}, nil)
	}
	call := func(s *sdk.ClientSession, name string, args map[string]any, wantErr bool) []byte {
		t.Helper()
		res, err := s.CallTool(ctx, &sdk.CallToolParams{Name: "boxctl_" + name, Arguments: args})
		if err != nil || res.IsError != wantErr {
			t.Fatalf("%s: unexpected MCP result", name)
		}
		data, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if ordinary, err := connect(); err == nil {
		_ = ordinary.Close()
		t.Fatal("ordinary mode started without an administrator")
	}
	beforeSetup := writes.Load()
	if beforeSetup != 1 || logins.Load() != 1 {
		t.Fatal("ordinary mode must attempt only its standard login")
	}
	setup, err := connect("--setup")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = setup.Close() }()
	listed, err := setup.ListTools(ctx, nil)
	if err != nil || len(listed.Tools) != 2 {
		t.Fatal("setup mode must list exactly two tools")
	}
	for _, tool := range listed.Tools {
		if tool.Name != "boxctl_setup_status" && tool.Name != "boxctl_setup_initialize" {
			t.Fatal("setup mode exposed an unrelated tool")
		}
	}
	if !bytes.Contains(call(setup, "setup_status", nil, false), []byte(`"required":true`)) {
		t.Fatal("missing initial setup state")
	}
	call(setup, "setup_initialize", nil, true)
	call(setup, "setup_initialize", map[string]any{"confirm": true, "password": "injected"}, true)
	confirm := map[string]any{"confirm": true}
	if err := os.Remove(secretFile); err != nil {
		t.Fatal(err)
	}
	call(setup, "setup_initialize", confirm, true)
	setSecret(password)
	if writes.Load() != beforeSetup {
		t.Fatal("invalid initialization reached the panel")
	}
	if !bytes.Contains(call(setup, "setup_initialize", confirm, false), []byte(`"required":false`)) {
		t.Fatal("initial administrator creation failed")
	}
	if !bytes.Contains(call(setup, "setup_initialize", confirm, true), []byte("409")) {
		t.Fatal("duplicate initialization lost the panel conflict")
	}
	if _, err := setup.CallTool(ctx, &sdk.CallToolParams{Name: "boxctl_passkeys_list"}); err == nil {
		t.Fatal("setup process dispatched an authenticated tool")
	}
	if other, err := connect("--setup"); err == nil {
		_ = other.Close()
		t.Fatal("setup mode started for initialized panel")
	}
	if logins.Load() != 1 {
		t.Fatal("setup attempted a login")
	}

	var key web.StoredPasskey
	key.Name, key.RPID, key.Credential.ID = "Fixture key", "localhost", []byte("fixture-id")
	if err := store.UpdatePasskeys(ctx, func(state *web.PasskeyState, _ web.Credential) error {
		state.UserHandle = make([]byte, 32)
		state.Passkeys = []web.StoredPasskey{key}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	authenticated, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = authenticated.Close() }()
	if _, err := authenticated.CallTool(ctx, &sdk.CallToolParams{Name: "boxctl_setup_initialize", Arguments: confirm}); err == nil {
		t.Fatal("ordinary mode dispatched initialization")
	}
	id := base64.RawURLEncoding.EncodeToString(key.Credential.ID)
	deleteKey := map[string]any{"id": id, "confirm": true}
	before := writes.Load()
	call(authenticated, "passkeys_delete", map[string]any{"id": id}, true)
	call(authenticated, "passkeys_delete", map[string]any{"id": id, "confirm": true, "passwordFile": "untrusted-path"}, true)
	if err := os.Remove(secretFile); err != nil {
		t.Fatal(err)
	}
	call(authenticated, "passkeys_delete", deleteKey, true)
	setSecret(password)
	if writes.Load() != before {
		t.Fatal("invalid deletion reached the panel")
	}
	stripCSRF.Store(true)
	call(authenticated, "passkeys_delete", deleteKey, true)
	stripCSRF.Store(false)
	setSecret(wrong)
	if !bytes.Contains(call(authenticated, "passkeys_delete", deleteKey, true), []byte("403")) {
		t.Fatal("the panel must reject incorrect fresh credentials")
	}
	if !bytes.Contains(call(authenticated, "passkeys_list", nil, false), []byte(id)) {
		t.Fatal("denied deletion changed registered passkeys")
	}
	setSecret(password)
	call(authenticated, "passkeys_delete", deleteKey, false)
	keys, err := store.LoadPasskeys(ctx)
	if err != nil || len(keys.Passkeys) != 0 || logins.Load() != 2 {
		t.Fatal("confirmed deletion must use the existing authenticated session and persist")
	}
}
