package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kontsevoye/boxctl/internal/app"
	"github.com/kontsevoye/boxctl/internal/rulelist"
	"github.com/kontsevoye/boxctl/internal/web"
)

type fixtureCore struct {
	web.CoreService
	closed chan string
}

func (c fixtureCore) CloseConnection(_ context.Context, id string) error { c.closed <- id; return nil }
func (c fixtureCore) CloseAllConnections(context.Context) error          { c.closed <- "all"; return nil }

func (fixtureCore) Status(context.Context) (web.StatusSnapshot, error) {
	return web.StatusSnapshot{Healthy: true, Version: "fixture-release", Core: web.CoreHealth{Name: "mihomo", State: "running"}}, nil
}

func (fixtureCore) Doctor(context.Context) web.DoctorDiagnostics {
	return web.DoctorDiagnostics{Checks: []web.DiagnosticCheck{{Name: "fixture-health", OK: false}}}
}
func (fixtureCore) Firewall(context.Context) (web.FirewallDiagnostics, error) {
	return web.FirewallDiagnostics{OK: true, Owned: true}, nil
}

type fixtureBackups struct{ data []byte }

func (b fixtureBackups) ExportBackup(context.Context, web.BackupExportOptions) (web.BackupArchive, error) {
	return web.BackupArchive{Filename: "fixture.tar.gz", Data: b.data}, nil
}
func (b fixtureBackups) ImportBackup(_ context.Context, in web.BackupImport) (web.BackupImportResult, error) {
	return web.BackupImportResult{Imported: bytes.Equal(in.Data, b.data)}, nil
}

func (fixtureCore) ProxyGroups(context.Context) ([]web.ProxyGroup, error) {
	return []web.ProxyGroup{{Name: "Auto", Selected: "Node 2"}, {Name: "Direct", Selected: "DIRECT"}}, nil
}

func (fixtureCore) Rules(context.Context) ([]web.Rule, error) {
	return []web.Rule{{Index: 0, Type: "DOMAIN", Payload: "example.test", Action: "DIRECT"}, {Index: 1, Type: "MATCH", Action: "Auto"}}, nil
}

func (fixtureCore) StreamConnections(context.Context) (<-chan web.ConnectionStreamSnapshot, error) {
	out := make(chan web.ConnectionStreamSnapshot, 1)
	out <- web.ConnectionStreamSnapshot{Closed: []web.Connection{{ID: "historical", Host: "past.example"}}, Active: []web.Connection{
		{ID: "first", Network: "tcp", SourceIP: "192.0.2.1", Host: "alpha.example", Outbound: "proxy"},
		{ID: "second", Network: "udp", SourceIP: "192.0.2.2", Host: "beta.example", Outbound: "direct"},
	}}
	close(out)
	return out, nil
}

func buildMCPBinary(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "boxctl")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	if buf, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build boxctl: %v: %s", err, buf)
	}
	return binary
}

func TestMCPAuthenticatedStdio(t *testing.T) {
	binary := buildMCPBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	root := t.TempDir()
	credentials, err := app.NewCredentialStore(root)
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	if err := credentials.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	settings, err := app.NewSettingsService(root)
	if err != nil {
		t.Fatal(err)
	}
	preparer, err := app.NewActiveMihomoPreparer(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	const configText = "rules: [\"MATCH,DIRECT\"]\n"
	if err := os.WriteFile(preparer.Layout.MihomoConfig, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	lists := &rulelist.Store{Directory: filepath.Join(root, "rules")}
	backup := fixtureBackups{data: []byte("synthetic private archive")}
	backupDir := filepath.Join(root, "backup")
	if err := os.Mkdir(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	core := fixtureCore{closed: make(chan string, 2)}
	services := web.Services{Diagnostics: fixtureCore{}, Backups: backup,
		Credentials: credentials, SessionSecrets: credentials, Settings: settings,
		RuleLists: app.RuleListService{Store: lists}, Core: core, Status: fixtureCore{}, Config: &app.ConfigService{Preparer: preparer},
	}
	checkGuard := addGuardFixture(t, &services, credentials.State)
	handler, err := web.NewHandler(web.Config{CookieSecure: true}, services)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int64
	var stripCSRF atomic.Bool
	httpServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if stripCSRF.Load() {
			r.Header.Del("X-CSRF-Token")
		}
		if r.URL.Path == "/api/v1/router/connections/reset" {
			serveResetFixture(handler, w, r)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	ca := filepath.Join(root, "fixture-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httpServer.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "mcp-password")
	if err := os.WriteFile(file, []byte(password+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	connect := func() (*sdk.ClientSession, error) {
		cmd := exec.CommandContext(ctx, binary, "mcp", "stdio")
		cmd.Env = append(os.Environ(), "BOXCTL_URL="+httpServer.URL, "BOXCTL_PASSWORD_FILE="+file, "BOXCTL_CA_FILE="+ca, "BOXCTL_BACKUP_DIR="+backupDir)
		client := sdk.NewClient(&sdk.Implementation{Name: "boxctl-test", Version: "test"}, nil)
		return client.Connect(ctx, &sdk.CommandTransport{Command: cmd}, nil)
	}
	session, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]*sdk.Tool{}
	for _, tool := range tools.Tools {
		found[tool.Name] = tool
	}
	for _, name := range []string{"boxctl_connections_current", "boxctl_connections_reset_router", "boxctl_diagnostics_doctor", "boxctl_diagnostics_firewall"} {
		if found[name] == nil {
			t.Errorf("missing tool %s", name)
		}
	}

	call := func(name string, args map[string]any, wantError bool) json.RawMessage {
		t.Helper()
		result, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "boxctl_" + name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError != wantError {
			t.Fatalf("%s isError=%v: %v", name, result.IsError, result.Content)
		}
		var payload struct {
			Data  json.RawMessage
			Error string
		}
		text, ok := result.Content[0].(*sdk.TextContent)
		if !ok {
			t.Fatalf("%s missing text result", name)
		}
		if err := json.Unmarshal([]byte(text.Text), &payload); err != nil {
			t.Fatal(err)
		}
		if name == "connections_reset_router" {
			var fields map[string]any
			if err := json.Unmarshal([]byte(text.Text), &fields); err != nil || !reflect.DeepEqual(fields, result.StructuredContent) {
				t.Fatal("router reset structured content and text fallback differ")
			}
		}
		if wantError {
			return json.RawMessage(text.Text)
		}
		return payload.Data
	}
	var status web.StatusSnapshot
	if err := json.Unmarshal(call("status_get", nil, false), &status); err != nil || status.Version != "fixture-release" || !status.Healthy {
		t.Fatalf("read fixture status: %+v, %v", status, err)
	}
	var config web.RawConfigDocument
	if err := json.Unmarshal(call("config_get", nil, false), &config); err != nil || config.Content != configText || config.Revision == "" {
		t.Fatalf("config read failed: %v", err)
	}
	var rules []web.Rule
	if err := json.Unmarshal(call("rules_list", map[string]any{"action": "DIRECT"}, false), &rules); err != nil || len(rules) != 1 || rules[0].Payload != "example.test" {
		t.Fatalf("filtered rules: %+v, %v", rules, err)
	}
	var groups []web.ProxyGroup
	if err := json.Unmarshal(call("groups_list", map[string]any{"group": "Auto"}, false), &groups); err != nil || len(groups) != 1 || groups[0].Selected != "Node 2" {
		t.Fatalf("filtered groups: %+v, %v", groups, err)
	}
	var connections []web.Connection
	if err := json.Unmarshal(call("connections_current", map[string]any{"network": "udp"}, false), &connections); err != nil {
		t.Fatal(err)
	}
	if len(connections) != 1 || connections[0].ID != "second" {
		t.Fatalf("filtered connections: %+v", connections)
	}

	var summary struct{ Active, Closed int }
	if err := json.Unmarshal(call("connections_summary", nil, false), &summary); err != nil || summary.Active != 2 || summary.Closed != 1 {
		t.Fatalf("connection summary: %+v, %v", summary, err)
	}
	var closed []web.Connection
	if err := json.Unmarshal(call("connections_closed", map[string]any{"site": "past.example"}, false), &closed); err != nil || len(closed) != 1 || closed[0].ID != "historical" {
		t.Fatalf("first closed snapshot: %+v, %v", closed, err)
	}
	if doctor := call("diagnostics_doctor", nil, true); !bytes.Contains(doctor, []byte("fixture-health")) {
		t.Fatal("failed named diagnostic missing from tool result")
	}
	if firewall := call("diagnostics_firewall", nil, false); !bytes.Contains(firewall, []byte(`"owned":true`)) {
		t.Fatal("firewall diagnostics missing")
	}

	before := requests.Load()
	for _, args := range []map[string]any{nil, {"confirm": false}, {"confirm": "true"}, {"confirm": true, "path": "/api/v1/status"}} {
		call("connections_reset_router", args, true)
	}
	const marker = "synthetic-invalid-value-canary"
	for _, tc := range []struct {
		name  string
		args  map[string]any
		field string
	}{
		{"config_validate", map[string]any{"content": map[string]string{"credential": marker}}, "content"},
		{"subscriptions_create", map[string]any{"name": "demo", "shareLinks": "demo", "headers": map[string]any{"X-Test": []string{marker}}}, "headers"},
	} {
		reply := call(tc.name, tc.args, true)
		if bytes.Contains(reply, []byte(marker)) || !bytes.Contains(reply, []byte(tc.field)) {
			t.Fatalf("%s validation failed to return a safe field error", tc.name)
		}
	}
	call("profiles_create", map[string]any{"name": "demo"}, true)
	call("profiles_update", map[string]any{"id": "demo", "engine": "unknown"}, true)
	call("profiles_update", map[string]any{"id": "demo", "sourceUrl": "https://example.invalid", "content": "rules: []"}, true)
	call("subscriptions_update", map[string]any{"id": "demo", "sourceUrl": "https://example.invalid", "shareLinks": "demo"}, true)
	call("subscriptions_create", map[string]any{"name": "demo", "shareLinks": "demo", "sourceUrl": "https://example.invalid"}, true)
	call("subscriptions_create", map[string]any{"name": "demo", "shareLinks": "demo", "engine": "sing-box"}, true)
	call("rule_lists_create", map[string]any{"name": "off", "format": "text", "content": "test", "enabled": false}, true)
	call("management_update", map[string]any{"publicOrigin": "", "allowedHosts": "", "tlsCertificate": "", "tlsKey": "", "revision": "fixture", "captureGuard": "unsupported"}, true)
	if requests.Load() != before {
		t.Fatal("invalid arguments reached the panel")
	}

	call("connections_close", map[string]any{"id": "core-test", "confirm": true}, false)
	call("connections_close_all", map[string]any{"confirm": true}, false)
	if len(core.closed) != 2 || <-core.closed != "core-test" || <-core.closed != "all" {
		t.Fatal("incorrect core close scope")
	}
	stripCSRF.Store(true)
	resetDenied := call("connections_reset_router", map[string]any{"confirm": true}, true)
	stripCSRF.Store(false)
	if !bytes.Contains(resetDenied, []byte("403")) {
		t.Fatal("router reset was not rejected by CSRF middleware")
	}
	checkGuard(call, requests.Load)

	// The panel enforces its normal session cookie and CSRF middleware for writes.
	stripCSRF.Store(true)
	rejection := call("rule_lists_create", map[string]any{"name": "csrf-test", "format": "text", "content": "test"}, true)
	stripCSRF.Store(false)
	if !bytes.Contains(rejection, []byte("403")) {
		t.Fatal("missing CSRF failure")
	}
	if _, err := lists.Get("csrf-test"); err == nil {
		t.Fatal("write succeeded without CSRF")
	}
	var created web.RuleListDocument
	if err := json.Unmarshal(call("rule_lists_create", map[string]any{"name": "test-sites", "engine": "mihomo", "enabled": true, "format": "text", "content": "DOMAIN,example.test"}, false), &created); err != nil {
		t.Fatal(err)
	}
	item, err := lists.Get("test-sites")
	if err != nil || item.Revision == "" || item.Revision != created.Revision {
		t.Fatalf("persisted list revision mismatch: %v", err)
	}
	call("rule_lists_get", map[string]any{"id": "test-sites"}, false)
	conflict := call("rule_lists_update", map[string]any{"id": created.ID, "revision": created.Revision, "name": "different", "content": "discarded"}, true)
	if !bytes.Contains(conflict, []byte("rule_list_name_immutable")) {
		t.Fatal("rename conflict missing")
	}
	var updated web.RuleListDocument
	if err := json.Unmarshal(call("rule_lists_update", map[string]any{"id": created.ID, "revision": created.Revision, "name": created.Name, "format": "text", "enabled": true, "content": ""}, false), &updated); err != nil || !updated.Enabled || updated.Content != "" || updated.Revision == created.Revision {
		t.Fatal("failed to clear enabled local list")
	}
	call("rule_lists_delete", map[string]any{"id": "test-sites", "revision": "stale", "confirm": true}, true)
	if _, err := lists.Get("test-sites"); err != nil {
		t.Fatal("stale deletion modified stored list")
	}
	call("rule_lists_delete", map[string]any{"id": "test-sites", "revision": updated.Revision, "confirm": true}, false)

	var archived struct {
		ArchiveID string
		Bytes     int
	}
	exported := call("backups_export", nil, false)
	if err := json.Unmarshal(exported, &archived); err != nil || archived.Bytes != len(backup.data) || strings.Contains(string(exported), string(backup.data)) {
		t.Fatal("backup metadata invalid")
	}
	filename := filepath.Join(backupDir, archived.ArchiveID+".tar.gz")
	fi, err := os.Lstat(filename)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("missing owner-only backup")
	}
	b, err := os.ReadFile(filename)
	if err != nil || !bytes.Equal(b, backup.data) {
		t.Fatal("incorrect archived bytes")
	}
	call("backups_import", map[string]any{"archiveId": "../escape", "confirm": true}, true)
	for _, target := range []string{filename, filepath.Base(filename)} {
		link := rand.Text()
		if err := os.Symlink(target, filepath.Join(backupDir, link+".tar.gz")); err != nil {
			t.Fatal(err)
		}
		before := requests.Load()
		call("backups_import", map[string]any{"archiveId": link, "confirm": true}, true)
		if requests.Load() != before {
			t.Fatal("symlinked backup reached panel")
		}
	}
	restored := call("backups_import", map[string]any{"archiveId": archived.ArchiveID, "confirm": true}, false)
	if !bytes.Contains(restored, []byte(`"imported":true`)) {
		t.Fatal("restored bytes did not match")
	}
	if err := os.WriteFile(file, []byte(rand.Text()), 0o600); err != nil {
		t.Fatal(err)
	}
	if bad, err := connect(); err == nil {
		_ = bad.Close()
		t.Fatal("wrong password established an MCP session")
	}
}
