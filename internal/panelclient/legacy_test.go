package panelclient

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func testClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c, err := New(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func sendData(w http.ResponseWriter, data string) { _, _ = fmt.Fprintf(w, `{"data":%s}`, data) }

func TestLegacyInventoryAndUpdateDispatch(t *testing.T) {
	for _, tc := range []struct {
		name, engine, core   string
		catalog, read, write int
		legacy, scoped       int
		ok                   bool
	}{
		{"old manager", "mihomo", "mihomo", 404, 404, 404, 1, 0, true},
		{"scoped", "mihomo", "mihomo", 200, 200, 200, 0, 1, true},
		{"unsupported write", "mihomo", "mihomo", 200, 200, 501, 1, 1, true},
		{"missing write", "mihomo", "mihomo", 200, 200, 404, 0, 1, false},
		{"forbidden write", "mihomo", "mihomo", 200, 200, 403, 0, 1, false},
		{"conflicting write", "mihomo", "mihomo", 200, 200, 409, 0, 1, false},
		{"forbidden scoped read", "mihomo", "mihomo", 404, 401, 200, 0, 0, false},
		{"forbidden catalog", "mihomo", "mihomo", 403, 404, 404, 0, 0, false},
		{"known catalog missing scoped engine", "mihomo", "mihomo", 200, 404, 404, 0, 0, false},
		{"other active engine", "mihomo", "sing-box", 404, 404, 404, 0, 0, false},
		{"legacy sing-box install", "sing-box", "mihomo", 404, 404, 404, 0, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var legacy, scoped atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/engines":
					w.WriteHeader(tc.catalog)
					sendData(w, `[{"id":"mihomo"}]`)
				case "/api/v1/core/capabilities":
					sendData(w, fmt.Sprintf(`{"coreName":%q,"coreVersion":"v1"}`, tc.core))
				case "/api/v1/engines/" + tc.engine + "/update":
					if r.Method == "POST" {
						scoped.Add(1)
						w.WriteHeader(tc.write)
					} else {
						w.WriteHeader(tc.read)
					}
					sendData(w, `{}`)
				case "/api/v1/core/update":
					if r.Method == "POST" {
						legacy.Add(1)
					}
					sendData(w, `{"updated":true}`)
				default:
					t.Errorf("unexpected endpoint %s", r.URL.Path)
				}
			})
			in := Input{Params: map[string]string{"engine": tc.engine}, Confirm: true}
			if tc.name == "old manager" {
				list, err := c.Run(t.Context(), "engines.list", Input{})
				if err != nil || !strings.Contains(string(list), `"version":"v1"`) || !strings.Contains(string(list), `"id":"mihomo"`) {
					t.Fatalf("legacy inventory %s %v", list, err)
				}
				if _, err = c.Run(t.Context(), "engines.check", in); err != nil {
					t.Fatal(err)
				}
			}
			_, err := c.Run(t.Context(), "engines.install", in)
			if (err == nil) != tc.ok || int(legacy.Load()) != tc.legacy || int(scoped.Load()) != tc.scoped {
				t.Fatalf("scoped=%d legacy=%d err=%v", scoped.Load(), legacy.Load(), err)
			}
		})
	}
}

func TestProfileFallbackPreservesTarget(t *testing.T) {
	for _, tc := range []struct {
		name, engine                    string
		active, switchDuringRead, valid bool
		code                            int
	}{
		{"verified", "mihomo", true, false, true, 404}, {"unsupported", "mihomo", true, false, true, 501},
		{"inactive", "mihomo", false, false, false, 404}, {"changed", "mihomo", true, true, false, 404},
		{"other engine", "sing-box", true, false, false, 404}, {"unauthorized", "mihomo", true, false, false, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := tc.engine + ":main"
			var identityCalls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/profiles/" + id + "/config":
					w.WriteHeader(tc.code)
				case "/api/v1/profiles/" + id:
					n := identityCalls.Add(1)
					if tc.code == 403 {
						t.Error("fallback after denied scoped read")
					}
					sendData(w, fmt.Sprintf(`{"id":%q,"engine":%q,"active":%t}`, id, tc.engine, tc.active && (!tc.switchDuringRead || n == 1)))
				case "/api/v1/config":
					if r.Method != "GET" || !tc.active || tc.engine != "mihomo" || tc.code == 403 {
						t.Error("unscoped access to incorrect target")
					}
					sendData(w, `{"revision":"r1","content":"rules: []","format":"yaml"}`)
				default:
					t.Errorf("unexpected %s", r.URL.Path)
				}
			})
			data, err := c.Run(t.Context(), "rules.configured", Input{Params: map[string]string{"id": id}})
			if (err == nil) != tc.valid || tc.valid && !strings.Contains(string(data), `"rules":[]`) {
				t.Fatalf("%s %v", data, err)
			}
			_, err = c.Run(t.Context(), "rules.delete", Input{Params: map[string]string{"id": id, "revision": "r1", "index": "0"}, Confirm: true})
			if err == nil {
				t.Fatal("unbound rule deletion accepted")
			}
			_, err = c.Run(t.Context(), "profiles.save", Input{Params: map[string]string{"id": id}, Body: json.RawMessage(`{"revision":"r1","content":"rules: []"}`)})
			if err == nil {
				t.Fatal("unbound profile save accepted")
			}
		})
	}
}

func TestSearchUsesDisplayedValuesAndProviderIdentity(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/core/proxies":
			sendData(w, `[{"name":"Office","type":"Selector","selected":"East","options":[{"name":"East"},{"name":"West","provider":"sub"}]}]`)
		case "/api/v1/core/proxies/delay":
			calls.Add(1)
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			provider, ok := body["provider"]
			if body["proxy"] == "East" && ok || body["proxy"] == "West" && provider != "sub" {
				t.Error("wrong provider identity")
			}
			sendData(w, `{"delayMs":1}`)
		default:
			t.Error(r.URL.Path)
		}
	})
	for _, p := range []string{"^office$", "^east$", "^West$", "name", "type", "Selector"} {
		result, err := c.Run(t.Context(), "groups.list", Input{Params: map[string]string{"search": p}})
		if err != nil || strings.Contains(string(result), "Office") != strings.HasPrefix(p, "^") {
			t.Fatalf("%s: %s %v", p, result, err)
		}
	}
	_, err := c.Run(t.Context(), "groups.delay", Input{Params: map[string]string{"search": "^office$"}})
	if err != nil || calls.Load() != 2 {
		t.Fatalf("delays: %d %v", calls.Load(), err)
	}
	rules := json.RawMessage(`[{"type":"DOMAIN","payload":"foo[","action":"DIRECT"}]`)
	for _, q := range []string{"payload", "^DIRECT$", "foo["} {
		raw, err := project("rules.list", map[string]string{"search": q}, rules)
		if err != nil || (string(raw) == "[]") != (q == "payload") {
			t.Fatalf("%s %s %v", q, raw, err)
		}
	}
}

func TestDisplayedConnectionSortAndSearch(t *testing.T) {
	for _, tc := range []struct{ sort, fieldsA, fieldsB string }{
		{"host", `"destination":"z.test","destinationPort":"443"`, `"host":"a.test"`},
		{"host", `"host":"foo","destinationPort":"443"`, `"host":"foo","destinationPort":"123"`},
		{"rule", `"rule":"DOMAIN","rulePayload":"zzz"`, `"rule":"DOMAIN","rulePayload":"aaa"`},
		{"type", `"type":"tcp","network":"zzz"`, `"type":"tcp","network":"aaa"`},
		{"chains", `"chains":["a","z"]`, `"outbound":"b"`},
	} {
		snap := json.RawMessage(fmt.Sprintf(`{"active":[{"id":"a",%s},{"id":"b",%s}]}`, tc.fieldsA, tc.fieldsB))
		for _, order := range []string{"asc", "desc"} {
			raw, err := connectionView("connections.current", map[string]string{"sort": tc.sort, "order": order}, snap)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := records(raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 2 || (rows[0].str("id") == "b") != (order == "asc") {
				t.Fatalf("%s %s => %s", tc.sort, order, raw)
			}
		}
	}
	snap := json.RawMessage(`{"active":[{"id":"a","host":"foo","destinationPort":"443"}]}`)
	for _, q := range []string{"^foo:443$", "host", "id"} {
		raw, err := connectionView("connections.all", map[string]string{"search": q}, snap)
		if err != nil || (string(raw) != "[]") != (q == "^foo:443$") {
			t.Fatalf("%s => %s, %v", q, raw, err)
		}
	}
}
