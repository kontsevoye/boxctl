package panelclient_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kontsevoye/boxctl/internal/app"
	pc "github.com/kontsevoye/boxctl/internal/panelclient"
	"github.com/kontsevoye/boxctl/internal/rulelist"
	"github.com/kontsevoye/boxctl/internal/state"
	"github.com/kontsevoye/boxctl/internal/web"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func run(t *testing.T, c *pc.Client, id string, in pc.Input) json.RawMessage {
	t.Helper()
	r, err := c.Run(t.Context(), id, in)
	requireOK(t, err)
	return r
}

// Use the production session manager, credential store, CSRF middleware,
// revision checks and filesystem-backed profile and rule-list services.
func protected(t *testing.T, svc web.Services) *pc.Client {
	t.Helper()
	root := t.TempDir()
	cred, err := app.NewCredentialStore(root)
	requireOK(t, err)
	password := t.Name() + "-fixture"
	requireOK(t, cred.SetPassword(password))
	svc.Credentials, svc.SessionSecrets = cred, cred
	handler, err := web.NewHandler(web.Config{CookieSecure: true}, svc)
	requireOK(t, err)
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	cert := filepath.Join(root, "ca.pem")
	requireOK(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	passwordFile := filepath.Join(root, "client-password")
	requireOK(t, os.WriteFile(passwordFile, []byte(password+"\n"), 0600))
	t.Setenv("BOXCTL_URL", server.URL)
	t.Setenv("BOXCTL_PASSWORD_FILE", passwordFile)
	t.Setenv("BOXCTL_CA_FILE", cert)
	anon, err := pc.New(server.URL)
	requireOK(t, err)
	_, err = anon.Run(t.Context(), "auth.session", pc.Input{})
	var httpErr *pc.HTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != 401 {
		t.Fatalf("unauthenticated session: %v", err)
	}
	c, err := pc.FromEnv(t.Context())
	requireOK(t, err)
	if raw := run(t, c, "auth.session", pc.Input{}); strings.Contains(string(raw), "csrf") || !strings.Contains(string(raw), "administrator") {
		t.Fatalf("unexpected public identity")
	}
	return c
}

func TestRuleListCRUDThroughPanel(t *testing.T) {
	c := protected(t, web.Services{RuleLists: app.RuleListService{Store: &rulelist.Store{Directory: t.TempDir()}}})
	create, _ := pc.Lookup("rule-lists.create")
	raw := run(t, c, create.ID, pc.Input{Body: create.Example})
	var doc web.RuleListDocument
	requireOK(t, json.Unmarshal(raw, &doc))
	params := map[string]string{"id": doc.ID, "revision": doc.Revision}
	if doc.ID != "local" || doc.Revision == "" {
		t.Fatal("missing saved document")
	}
	if raw := run(t, c, "rule-lists.get", pc.Input{Params: map[string]string{"id": doc.ID}}); !strings.Contains(string(raw), doc.Revision) {
		t.Fatal("read returned different revision")
	}
	raw = run(t, c, "rule-lists.update", pc.Input{Params: params, Body: json.RawMessage(`{"content":"other.example"}`)})
	var changed web.RuleListDocument
	requireOK(t, json.Unmarshal(raw, &changed))
	if changed.Revision == doc.Revision || !strings.Contains(changed.Content, "other.example") {
		t.Fatal("update did not persist")
	}
	if _, err := c.Run(t.Context(), "rule-lists.delete", pc.Input{Params: params, Confirm: true}); err == nil {
		t.Fatal("stale deletion succeeded")
	}
	params["revision"] = changed.Revision
	run(t, c, "rule-lists.delete", pc.Input{Params: params, Confirm: true})
	if raw := run(t, c, "rule-lists.list", pc.Input{}); string(raw) != "[]" {
		t.Fatalf("list after deletion: %s", raw)
	}
}

func TestNativeRuleEditsThroughProfileStore(t *testing.T) {
	root := t.TempDir()
	profiles, err := app.NewProfilesService(root, nil)
	requireOK(t, err)
	configs := &app.ConfigService{Preparer: &app.ActiveMihomoPreparer{Profiles: profiles.Store}, ValidateEngine: func(context.Context, string, []byte) error { return nil }}
	c := protected(t, web.Services{Profiles: profiles, Config: configs})
	for _, tc := range []struct{ engine, source, newRule, replacement string }{
		{"mihomo", "# retain me\nmode: rule\nrules: [MATCH,DIRECT]\n", `"DOMAIN,example.org,DIRECT"`, `"MATCH,DIRECT"`},
		{"sing-box", `{"counter":9007199254740993,"route":{"rules":[],"final":"direct"}}`, `{"domain":["example.org"],"outbound":"direct"}`, `{"protocol":"dns","action":"hijack-dns"}`},
	} {
		profile := state.ActiveProfile{Engine: tc.engine, Name: "test"}
		requireOK(t, profiles.Store.Create(t.Context(), profile, []byte(tc.source)))
		id := tc.engine + ":test"
		p := map[string]string{"id": id}
		var view struct {
			Revision string
			Rules    []json.RawMessage
		}
		read := func() {
			raw := run(t, c, "rules.configured", pc.Input{Params: map[string]string{"id": id}})
			requireOK(t, json.Unmarshal(raw, &view))
			p["revision"] = view.Revision
		}
		read()
		originalCount := len(view.Rules)
		old := view.Revision
		p["index"] = "0"
		run(t, c, "rules.create", pc.Input{Params: p, Body: json.RawMessage(`{"rule":` + tc.newRule + `}`)})
		if _, err := c.Run(t.Context(), "rules.delete", pc.Input{Params: p, Confirm: true}); err == nil {
			t.Fatal("stale index accepted")
		}
		read()
		if view.Revision == old || len(view.Rules) != originalCount+1 {
			t.Fatal("rule not inserted")
		}
		run(t, c, "rules.update", pc.Input{Params: p, Body: json.RawMessage(`{"rule":` + tc.replacement + `}`)})
		read()
		if !strings.Contains(string(view.Rules[0]), strings.Trim(tc.replacement, "\"")) {
			t.Fatalf("replacement missing: %s", view.Rules[0])
		}
		run(t, c, "rules.delete", pc.Input{Params: p, Confirm: true})
		read()
		if len(view.Rules) != originalCount {
			t.Fatal("rule not removed")
		}
		source, err := profiles.Store.Get(profile)
		requireOK(t, err)
		if tc.engine == "mihomo" && !strings.Contains(string(source), "# retain me") || tc.engine == "sing-box" && !strings.Contains(string(source), "9007199254740993") {
			t.Fatal("unrelated config lost")
		}
	}
}

type coreFixture struct {
	web.CoreService
	selected string
}

func (f *coreFixture) ProxyGroups(context.Context) ([]web.ProxyGroup, error) {
	return []web.ProxyGroup{{Name: "Office", Type: "Selector", Selected: f.selected, Options: []web.ProxyOption{{Name: "East", Provider: "sub"}, {Name: "West", Provider: "sub"}}}}, nil
}
func (f *coreFixture) SelectProxy(_ context.Context, group, proxy string) error {
	if group != "Office" {
		return web.ErrNotFound
	}
	f.selected = proxy
	return nil
}
func (*coreFixture) StreamConnections(context.Context) (<-chan web.ConnectionStreamSnapshot, error) {
	a := web.Connection{ID: "first", Host: "demo.example", SourceIP: "192.0.2.1", SourceHostname: "test-laptop", DestinationIP: "2001:db8::1", Network: "tcp", Rule: "DOMAIN", Chains: []string{"office"}}
	b := web.Connection{ID: "second", Host: "demo.example", Source: "192.0.2.10:80"}
	ch := make(chan web.ConnectionStreamSnapshot, 2)
	ch <- web.ConnectionStreamSnapshot{Active: []web.Connection{a, b}, Closed: []web.Connection{{ID: "earlier", Host: "before.example"}}}
	ch <- web.ConnectionStreamSnapshot{Active: []web.Connection{b}, Closed: []web.Connection{a}}
	close(ch)
	return ch, nil
}

func TestGroupSelectionAndObservedClosures(t *testing.T) {
	c := protected(t, web.Services{Core: &coreFixture{selected: "East"}})
	run(t, c, "groups.select", pc.Input{Body: json.RawMessage(`{"group":"Office","proxy":"West"}`)})
	summary := run(t, c, "connections.summary", pc.Input{})
	var counts struct{ Active, Closed int }
	requireOK(t, json.Unmarshal(summary, &counts))
	if counts.Active != 2 || counts.Closed != 1 {
		t.Fatal("incorrect connection summary")
	}
	options := run(t, c, "proxies.get", pc.Input{Params: map[string]string{"name": "West"}})
	if !strings.Contains(string(options), `"selected":true`) {
		t.Fatal("selected option missing")
	}
	var group web.ProxyGroup
	requireOK(t, json.Unmarshal(run(t, c, "groups.get", pc.Input{Params: map[string]string{"group": "Office"}}), &group))
	if group.Selected != "West" {
		t.Fatal("selection not applied")
	}
	for _, tc := range []struct {
		view  string
		p     map[string]string
		n     int
		state string
	}{
		{"closed", map[string]string{"client": "test-laptop", "address": "2001:db8::1", "site": "example", "rule": "DOMAIN", "chain": "office", "network": "tcp", "samples": "2"}, 1, "closed"},
		{"all", map[string]string{"client": "192.0.2.1", "samples": "2"}, 1, "closed"},
		{"closed", map[string]string{"site": "before.example"}, 1, "closed"},
		{"all", map[string]string{"samples": "2"}, 2, "closed"},
		{"current", map[string]string{"id": "second"}, 1, "current"},
	} {
		raw := run(t, c, "connections."+tc.view, pc.Input{Params: tc.p})
		var rows []struct{ ID, State string }
		requireOK(t, json.Unmarshal(raw, &rows))
		if len(rows) != tc.n || rows[0].State != tc.state {
			t.Fatalf("%s: %s", tc.view, raw)
		}
	}
}

func TestRouterResetRequiresConfirmationAndReturnsPartialData(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/v1/router/connections/reset" || r.Method != "POST" {
			t.Errorf("unexpected reset route")
		}
		var input struct{ Confirm bool }
		if json.NewDecoder(r.Body).Decode(&input) != nil || !input.Confirm {
			t.Errorf("missing wire confirmation")
		}
		_, _ = w.Write([]byte(`{"data":{"status":"partial","core":"closed","conntrack":"flushed","offload":"failed"}}`))
	}))
	defer server.Close()
	c, err := pc.New(server.URL)
	requireOK(t, err)
	if _, err := c.Run(t.Context(), "connections.reset-router", pc.Input{}); err == nil || calls != 0 {
		t.Fatal("unguarded reset")
	}
	raw, err := c.Run(t.Context(), "connections.reset-router", pc.Input{Confirm: true})
	if err == nil || !strings.Contains(string(raw), `"offload":"failed"`) || calls != 1 {
		t.Fatal("lost partial failure")
	}
}

func TestClientOriginAndRedirectPolicy(t *testing.T) {
	for _, origin := range []string{"http://router.example", "https://user:pass@example.org", "https://example.org/path", "https://example.org/?q=1"} {
		if _, err := pc.New(origin); err == nil {
			t.Fatal("accepted invalid panel origin")
		}
	}
	recipient := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("forwarded credentials") }))
	defer recipient.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, recipient.URL, http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	c, err := pc.New(s.URL)
	requireOK(t, err)
	if err := c.Login(t.Context(), "fixture"); err == nil {
		t.Fatal("followed redirect")
	}
}

func TestCredentialsNeverReturnReflectedRequest(t *testing.T) {
	const pw = "fixture-reflected-credential"
	for _, failure := range []bool{false, true} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["password"] != pw {
				t.Error("expected protected input")
			}
			if failure {
				w.WriteHeader(403)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": pw, "message": pw}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"required": false, "reflected": body}})
		}))
		t.Cleanup(server.Close)
		c, err := pc.New(server.URL)
		requireOK(t, err)
		t.Setenv("BOXCTL_URL", server.URL)
		file := filepath.Join(t.TempDir(), "password")
		requireOK(t, os.WriteFile(file, []byte(pw), 0600))
		t.Setenv("BOXCTL_PASSWORD_FILE", file)
		for _, id := range []string{"setup.initialize", "passkeys.delete", "auth.login"} {
			var out json.RawMessage
			in := pc.Input{Confirm: true}
			if id == "passkeys.delete" {
				in.Params = map[string]string{"id": "test-key"}
			}
			if id == "auth.login" {
				err = c.Login(t.Context(), pw)
			} else {
				out, err = c.Run(t.Context(), id, in)
			}
			if strings.Contains(string(out), pw) || err != nil && strings.Contains(err.Error(), pw) {
				t.Fatalf("%s exposed reflected credential", id)
			}
			if err == nil && (failure || string(out) != `{"required":false}`) {
				t.Fatalf("unexpected credential success for %s", id)
			}
		}
	}
}

func TestBlankApplyCannotRestartActiveProfile(t *testing.T) {
	profiles, err := app.NewProfilesService(t.TempDir(), nil)
	requireOK(t, err)
	profile := state.ActiveProfile{Engine: "mihomo", Name: "office"}
	requireOK(t, profiles.Store.Create(t.Context(), profile, []byte("rules: []\n")))
	requireOK(t, profiles.Store.Activate(t.Context(), profile))
	var restarts, reloads int
	configs := &app.ConfigService{
		Preparer:       &app.ActiveMihomoPreparer{Profiles: profiles.Store},
		ValidateEngine: func(context.Context, string, []byte) error { return nil },
		OnChanged:      func(context.Context) (bool, error) { restarts++; return true, nil },
		OnReload:       func(context.Context) (bool, error) { reloads++; return true, nil },
	}
	c := protected(t, web.Services{Profiles: profiles, Config: configs})
	for _, id := range []string{"config.save", "profiles.save"} {
		var params map[string]string
		if id == "profiles.save" {
			params = map[string]string{"id": "mihomo:office"}
		}
		for _, mode := range []string{" ", "reload", "restart", "other"} {
			var doc web.RawConfigDocument
			requireOK(t, json.Unmarshal(run(t, c, "config.get", pc.Input{}), &doc))
			b, _ := json.Marshal(map[string]string{"revision": doc.Revision, "content": doc.Content, "apply": mode})
			r, err := c.Run(t.Context(), id, pc.Input{Body: b, Params: params})
			if mode == "other" {
				var invalid *pc.InputError
				if !errors.As(err, &invalid) {
					t.Fatal("accepted invalid apply mode")
				}
				continue
			}
			requireOK(t, err)
			var result web.ConfigSaveResult
			requireOK(t, json.Unmarshal(r, &result))
			if mode == " " {
				if result.Apply != "save" || result.Applied || restarts != 0 || reloads != 0 {
					t.Fatal("blank apply invoked a lifecycle change")
				}
			} else if result.Apply != mode {
				t.Fatalf("explicit mode %s lost", mode)
			}
		}
		if restarts != 1 || reloads != 1 {
			t.Fatal("explicit apply callbacks missing")
		}
		restarts, reloads = 0, 0
	}
}

func TestProtectedFilePathsStayLocal(t *testing.T) {
	const canary = "private-path-canary"
	path := filepath.Join(t.TempDir(), canary)
	t.Setenv("BOXCTL_PASSWORD_FILE", path)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("attempted network access with missing credential")
	}))
	t.Cleanup(server.Close)
	t.Setenv("BOXCTL_URL", server.URL)
	c, err := pc.New(server.URL)
	requireOK(t, err)
	check := func(err error) {
		t.Helper()
		if err == nil || strings.Contains(err.Error(), canary) || !strings.Contains(err.Error(), "does not exist") {
			t.Fatal("expected a path-free missing file diagnostic")
		}
	}
	_, err = pc.FromEnv(t.Context())
	check(err)
	for _, id := range []string{"setup.initialize", "passkeys.delete"} {
		a, _ := pc.Lookup(id)
		_, err = a.ReadBodyFile(path, 8192)
		check(err)
		in := pc.Input{Confirm: true}
		if id == "passkeys.delete" {
			in.Params = map[string]string{"id": "AQ"}
		}
		_, err = c.Run(t.Context(), id, in)
		check(err)
	}
}

func TestProtectedFileOriginBinding(t *testing.T) {
	posts := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts++
		if r.Method == "DELETE" {
			w.WriteHeader(204)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"required":false}}`))
	}))
	t.Cleanup(server.Close)
	cert := filepath.Join(t.TempDir(), "ca.pem")
	requireOK(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	t.Setenv("BOXCTL_CA_FILE", cert)
	path := filepath.Join(t.TempDir(), "password")
	requireOK(t, os.WriteFile(path, []byte("fixture-password"), 0600))
	t.Setenv("BOXCTL_PASSWORD_FILE", path)
	t.Setenv("BOXCTL_URL", strings.Replace(server.URL, "https://", "HTTPS://", 1)+"/")
	c, err := pc.New(server.URL)
	requireOK(t, err)
	for _, id := range []string{"setup.initialize", "passkeys.delete"} {
		in := pc.Input{Confirm: true}
		if id == "passkeys.delete" {
			in.Params = map[string]string{"id": "AQ"}
		}
		run(t, c, id, in)
	}
	t.Setenv("BOXCTL_URL", "https://other.invalid")
	if _, err := c.Run(t.Context(), "setup.initialize", pc.Input{Confirm: true}); err == nil || posts != 2 {
		t.Fatal("credential was not restricted to its configured origin")
	}
}

func TestResetRequiresExplicitEvidenceForAllComponents(t *testing.T) {
	for _, tc := range []struct {
		report  string
		success bool
	}{
		{`{"status":"complete","core":"closed","conntrack":"flushed","offload":"none"}`, true},
		{`{"status":"complete","core":"closed","conntrack":"flushed","offload":"retired"}`, true},
		{`{"status":"complete","core":"closed","conntrack":"flushed"}`, false},
		{`{"status":"complete","core":"closed","conntrack":"flushed","offload":"unknown"}`, false},
		{`{"status":"complete","core":"closed","conntrack":"flushed","offload":true}`, false},
		{`{"status":"complete","core":"unavailable","conntrack":"flushed","offload":"none"}`, false},
		{`{"status":"complete","core":"closed","conntrack":"failed","offload":"retired"}`, false},
		{`{"status":"partial","core":"closed","conntrack":"flushed","offload":"retired"}`, false},
		{`{"status":"complete","core":"closed","conntrack":"flushed","offload":"failed","Offload":"retired"}`, false},
		{`{"status":"complete","core":"closed","conntrack":"flushed","Offload":"retired","offload":"failed"}`, false},
		{`{"status":"complete","core":"closed","conntrack":"flushed","offload":"failed","offload":"retired"}`, false},
		{`{"status":"complete","core":"closed","conntrack":"flushed","Offload":"retired"}`, false},
		{`{"status":"partial","STATUS":"complete","core":"closed","conntrack":"flushed","offload":"retired"}`, false},
		{`{"status":"partial","status":"complete","core":"closed","conntrack":"flushed","offload":"retired"}`, false},
		{`{"status":"complete","core":"closed","conntrack":"flushed","offload":"retired","extra":{"offload":"failed"}}`, true},
		{`null`, false},
	} {
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if r.Method != "POST" || r.URL.Path != "/api/v1/router/connections/reset" {
				t.Error("unexpected reset request")
			}
			_, _ = w.Write([]byte(`{"data":` + tc.report + `}`))
		}))
		c, err := pc.New(server.URL)
		requireOK(t, err)
		got, err := c.Run(t.Context(), "connections.reset-router", pc.Input{Confirm: true})
		server.Close()
		if (err == nil) != tc.success || string(got) != tc.report || calls != 1 {
			t.Fatalf("report=%s result=%s error=%v calls=%d", tc.report, got, err, calls)
		}
	}
}

func TestResetSummaryNeverPromotesConflictingEvidence(t *testing.T) {
	for _, raw := range []string{
		`{"core":"closed","Core":"failed","conntrack":false,"offload":"retired"}`,
		`{"Core":"failed","core":"closed","conntrack":false,"offload":"retired"}`,
		`{"core":"closed","core":"closed","conntrack":false,"offload":"retired"}`,
		`{"CORE":"closed","conntrack":false,"offload":"retired"}`,
	} {
		got, err := pc.ParseRouterReset(json.RawMessage(raw))
		if !errors.Is(err, pc.ErrAmbiguousResetReport) || got.Core != "ambiguous" || got.Status != "unreported" || got.Conntrack != "invalid" || got.Offload != "retired" {
			t.Fatalf("misleading report: %#v %v", got, err)
		}
	}
}
