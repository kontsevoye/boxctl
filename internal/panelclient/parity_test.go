package panelclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Check the inventory against the server's actual registered handlers. Dynamic
// handler subtrees (core, profiles, etc.) are split into their user actions in
// the matrix, with additional tests for the operations and method contracts.
func TestPanelRouteAndMatrixInventory(t *testing.T) {
	matrix, err := os.ReadFile("../../docs/cli-parity.md")
	if err != nil {
		t.Fatal(err)
	}
	routes, err := os.ReadFile("../web/server.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range Actions() {
		if seen[a.ID] {
			t.Errorf("duplicate %s", a.ID)
		}
		seen[a.ID] = true
		if len(a.Example) > 0 && !json.Valid(a.Example) {
			t.Errorf("invalid body example for %s", a.ID)
		}
		row := " | `" + a.ID + "` | `" + a.Method + " " + a.Path + "` | "
		if strings.Count(string(matrix), row) != 1 {
			t.Errorf("%s missing or stale matrix row", a.ID)
		}
	}
	browserAndLogin := map[string]bool{"/auth/login": true, "/auth/passkeys/begin": true, "/auth/passkeys/finish": true, "/settings/passkeys/register/begin": true, "/settings/passkeys/register/finish": true}
	re := regexp.MustCompile(`HandleFunc\("/api/v1([^"]*)"`)
	for _, m := range re.FindAllStringSubmatch(string(routes), -1) {
		path := m[1]
		if path == "" || path == "/" || browserAndLogin[path] {
			continue
		}
		covered := false
		for _, a := range catalog {
			if a.Path == path || strings.HasSuffix(path, "/") && strings.HasPrefix(a.Path, path) || a.Stream && a.Path+"/stream" == path {
				covered = true
				break
			}
		}
		if !covered {
			t.Errorf("add a terminal action for registered panel route %s", path)
		}
	}
}

func TestSemanticFailuresRetainMachineReadableResults(t *testing.T) {
	for _, tc := range []struct{ id, data string }{
		{"diagnostics.doctor", `{"checks":[{"name":"core","ok":false}]}`}, {"diagnostics.firewall", `{"ok":false}`},
		{"config.validate", `{"valid":false,"diagnostics":[{"message":"invalid"}]}`}, {"connections.reset-router", `{"status":"failed"}`},
	} {
		r, err := project(tc.id, nil, json.RawMessage(tc.data))
		if err == nil || string(r) != tc.data {
			t.Errorf("lost %s failure details", tc.id)
		}
	}
}

func TestBackupAndBulkProviderContracts(t *testing.T) {
	var paths []string
	const content = "fixture archive"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/api/v1/backups/export":
			if r.URL.Query().Get("includeProviderCaches") != "true" {
				t.Error("missing export option")
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte(content))
		case "/api/v1/backups/import":
			var buf strings.Builder
			if _, err := io.Copy(&buf, r.Body); err != nil {
				t.Error(err)
			}
			if buf.String() != content || r.Header.Get("Content-Type") != "application/octet-stream" {
				t.Error("binary import mismatch")
			}
			_, _ = w.Write([]byte(`{"data":{"imported":true}}`))
		case "/api/v1/core/providers/proxy":
			_, _ = w.Write([]byte(`{"data":[{"name":"local","vehicleType":"File"},{"name":"remote 1","vehicleType":"HTTP"}]}`))
		case "/api/v1/core/providers/proxy/remote 1":
			_, _ = w.Write([]byte(`{"data":{"updated":true}}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.Run(t.Context(), "backups.export", Input{Params: map[string]string{"includeProviderCaches": "true"}})
	if err != nil {
		t.Fatal(err)
	}
	var data []byte
	if err = json.Unmarshal(raw, &data); err != nil || string(data) != content {
		t.Fatal("backup roundtrip failed")
	}
	if _, err = c.Run(t.Context(), "backups.import", Input{Binary: data, Confirm: true}); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Run(t.Context(), "providers.update-all", Input{Params: map[string]string{"kind": "proxy"}}); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 4 || paths[3] != "PUT /api/v1/core/providers/proxy/remote 1" {
		t.Fatal(paths)
	}
}

func TestWatchCancelsAndFiltersLogComponent(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: log\ndata: {\"component\":\"other\"}\n\nevent: log\ndata: {\"component\":\"core\"}\n\n"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer s.Close()
	c, err := New(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := 0
	err = c.Watch(ctx, "logs.system", Input{Params: map[string]string{"component": "core"}}, func(raw json.RawMessage) error {
		n++
		if !strings.Contains(string(raw), "core") {
			t.Error("wrong component")
		}
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("watch: events %d, err %v", n, err)
	}
}

func TestCanonicalPanelAuthorities(t *testing.T) {
	for input, want := range map[string]string{
		"HTTPS://PANEL.EXAMPLE:443/": "https://panel.example",
		"https://panel.example:444":  "https://panel.example:444",
		"HTTP://LOCALHOST:80":        "http://localhost",
		"http://[::1]:80":            "http://[::1]",
		"http://[::1]:9091/":         "http://[::1]:9091",
	} {
		got, err := panelOrigin(input)
		if err != nil || got != want {
			t.Errorf("panelOrigin(%q) = %q, %v", input, got, err)
		}
	}
}
