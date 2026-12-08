//go:build darwin || linux

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Auth and initial status are shared by these scenarios. Every other request
// must be accounted for by the individual fixture.
func reviewTerminal(t *testing.T, handler http.HandlerFunc, hidden ...string) (wait func(string), send func(string), quit func()) {
	t.Helper()
	return reviewTerminalAtWidth(t, 100, handler, hidden...)
}

func reviewTerminalAtWidth(t *testing.T, cols uint16, handler http.HandlerFunc, hidden ...string) (wait func(string), send func(string), quit func()) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "boxctl_session", Value: "review", Path: "/"})
			fmt.Fprint(w, `{"data":{"authenticated":true,"csrfToken":"review"}}`)
		case "/api/v1/status":
			fmt.Fprint(w, `{"data":{"healthy":true,"version":"review-fixture"}}`)
		default:
			handler(w, r)
		}
	}))
	t.Cleanup(server.Close)
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte("synthetic-login"), 0600); err != nil {
		t.Fatal(err)
	}
	wait, send, quit = panelTerminalAtWidth(t, cols, server.URL, path, hidden...)
	wait("review-fixture")
	return
}

func TestWriteOnlyFieldsUnderPTY(t *testing.T) {
	const url = "https://example.test/secret-url-canary"
	const raw = `{"name":"visible-record","SOurceURL":"https://example.test/secret-url-canary","ShareLinks":"share-canary","HEADERS":{"Authorization":"header-canary"}}`
	wait, send, quit := reviewTerminal(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/proxy-subscriptions":
			if string(body["sourceUrl"]) != `"`+url+`"` {
				t.Error("wrong source URL on wire")
			}
		case "PATCH /api/v1/proxy-subscriptions/sub-one":
			var expected map[string]json.RawMessage
			_ = json.Unmarshal([]byte(raw), &expected)
			for k, v := range expected {
				if string(body[k]) != string(v) {
					t.Errorf("changed request field %s", k)
				}
			}
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		fmt.Fprint(w, `{"data":{"saved":"subscription"}}`)
	}, "secret-url-canary", "share-canary", "header-canary")
	send("a")
	wait("Actions   ")
	send("/subscriptions.create\r\r")
	wait("Form   subscriptions.create")
	send("new-record\t" + url)
	wait("********")
	send("\x13")
	wait("[hidden]")
	wait("new-record")
	send("\x1b")
	wait("Form   subscriptions.create")
	wait("********")
	send("\x13")
	wait("Review   subscriptions.create")
	send("\r")
	wait("Result   subscriptions.create")

	send("a")
	wait("Actions   ")
	send("/\x15subscriptions.update\r\r")
	wait("Form   subscriptions.update")
	send("sub-one\t\t" + raw)
	wait("********")
	send("\x13")
	wait("[hidden]")
	wait("visible-record")
	wait("sub-one")
	send("\r")
	wait("Result   subscriptions.update")
	quit()
}

func TestMultilineFormUnderPTY(t *testing.T) {
	const content = "alpha.example\n  indented\n\nlast.example\n"
	path := filepath.Join(t.TempDir(), "body.json")
	data, _ := json.Marshal(map[string]string{"content": content})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	writes := make(chan string, 2)
	wait, send, quit := reviewTerminal(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PUT" || r.URL.Path != "/api/v1/rule-lists/item" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		var b struct{ Content string }
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		writes <- b.Content
		fmt.Fprint(w, `{"data":{"updated":true}}`)
	})
	send("a")
	wait("Actions   ")
	send("/rule-lists.update\r\r")
	wait("Form   rule-lists.update")
	send("item\trev\t\x1b[200~" + content + "\x1b[201~")
	wait("paste rejected")
	send("\x13\t\t\r")
	wait("paste rejected")
	select {
	case <-writes:
		t.Fatal("rejected paste wrote a request")
	default:
	}
	// Return from the submit button to content and clear the rejected edit.
	send("\x1b[Z\x1b[Z\x15\t@" + path + "\x13")
	wait("Review   rule-lists.update")
	send("\r")
	wait("Result   rule-lists.update")
	select {
	case got := <-writes:
		if got != content {
			t.Fatal("wire content lost whitespace")
		}
	default:
		t.Fatal("missing corrected write")
	}
	quit()
}

func TestFilteredStreamErrorUnderPTY(t *testing.T) {
	fail := make(chan struct{})
	wait, send, quit := reviewTerminal(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/core/dashboard":
			fmt.Fprint(w, `{"data":{"mode":"rule"}}`)
		case "/api/v1/core/dashboard/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: dashboard\ndata: {\"mode\":\"streaming\"}\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-fail:
			case <-r.Context().Done():
				return
			}
			fmt.Fprint(w, "event: dashboard\ndata: malformed\n\n")
		default:
			t.Error(r.URL.Path)
		}
	})
	send("a")
	wait("Actions   ")
	send("/dashboard.get\r\r")
	wait("Result   dashboard.get")
	send("w")
	wait("streaming")
	send("/mode\r")
	wait("Filter: mode")
	close(fail)
	wait("Request failed")
	wait("invalid JSON in panel event")
	send("a")
	wait("Actions   ")
	send("\x1b")
	wait("auth.session")
	quit()
}

func TestEndedSessionUnderPTY(t *testing.T) {
	for _, test := range []struct {
		name, id string
		watch    bool
	}{
		{"logout", "auth.logout", false}, {"read-401", "auth.session", false}, {"write-401", "service.start", false}, {"watch-401", "dashboard.get", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			sent := make(chan string, 3)
			wait, send, quit := reviewTerminal(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/api/v1/setup" && r.Method == "GET":
					fmt.Fprint(w, `{"data":{"publicStatus":true}}`)
				case r.URL.Path == "/api/v1/core/dashboard":
					fmt.Fprint(w, `{"data":{"mode":"rule"}}`)
				case test.id == "auth.logout" && r.URL.Path == "/api/v1/auth/logout" && r.Method == "POST":
					sent <- r.Method
					http.SetCookie(w, &http.Cookie{Name: "boxctl_session", Path: "/", MaxAge: -1})
					fmt.Fprint(w, `{"data":{"authenticated":false}}`)
				default:
					sent <- r.Method
					w.WriteHeader(401)
					fmt.Fprint(w, `{"error":{"code":"unauthorized","message":"fixture session expired"}}`)
				}
			})
			send("a")
			wait("Actions   ")
			send("/" + test.id + "\r\r")
			if test.name == "logout" || test.name == "write-401" {
				wait("Review   " + test.id)
				send("\r")
			}
			if test.watch {
				wait("Result   dashboard.get")
				send("w")
			}
			wait("Session ended.")
			if test.name == "logout" {
				wait("false")
			} else {
				wait("fixture session expired")
			}
			send("rwea")
			wait("3 of 3")
			send("s")
			wait("publicStatus")
			send("a")
			wait("3 of 3")
			send("/auth.session\r")
			wait("No matching actions")
			select {
			case <-sent:
			case <-time.After(time.Second):
				t.Fatal("missing first request")
			}
			select {
			case v := <-sent:
				t.Fatalf("ended session replayed a %s request", v)
			default:
			}
			quit()
		})
	}
}

func TestClipboardOrderingUnderPTY(t *testing.T) {
	// Use a gated, synthetic clipboard. The release file is created only after
	// the child has received Ctrl+V, Ctrl+S, Tab and Enter.
	dir := t.TempDir()
	bodyPath, releasePath := filepath.Join(dir, "content"), filepath.Join(dir, "release")
	t.Setenv("BOXCTL_PASTE_BODY", bodyPath)
	t.Setenv("BOXCTL_PASTE_RELEASE", releasePath)
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	helper := "#!/bin/sh\nwhile [ ! -f \"$BOXCTL_PASTE_RELEASE\" ]; do sleep 0.02; done\ncat \"$BOXCTL_PASTE_BODY\"\n"
	for _, name := range []string{"pbpaste", "xclip"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(helper), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(bodyPath, []byte("intended.example\nsecond.example"), 0600); err != nil {
		t.Fatal(err)
	}
	writes := make(chan string, 2)
	wait, send, quit := reviewTerminal(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Content string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		writes <- body.Content
		fmt.Fprint(w, `{"data":{"updated":true}}`)
	})
	release := func() {
		t.Helper()
		if err := os.WriteFile(releasePath, nil, 0600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(release)
	send("a")
	wait("Actions   ")
	send("/rule-lists.update\r\r")
	wait("Form   rule-lists.update")
	send("item\trev\tprevious.example")
	wait("previous.example")
	send("\x16\x13\t\r")
	wait("Reading clipboard")
	wait("Field: content")
	release()
	wait("paste rejected")
	send("\x13")
	wait("paste rejected")
	wait("Form   rule-lists.update")
	select {
	case <-writes:
		t.Fatal("sent stale content while waiting for clipboard")
	default:
	}

	if err := os.WriteFile(bodyPath, []byte("replacement.example"), 0600); err != nil {
		t.Fatal(err)
	}
	send("\x15\x16")
	wait("replacement.example")
	send("\x13")
	wait("Review   rule-lists.update")
	wait("replacement.example")
	send("\r")
	wait("Result   rule-lists.update")
	if got := <-writes; got != "replacement.example" {
		t.Fatalf("submitted %q, want the replacement", got)
	}
	quit()
}

func TestRouterResetReportUnderPTY(t *testing.T) {
	for _, test := range []struct {
		name, status, core, conntrack, offload string
		success                                bool
	}{
		{"retired", "complete", "closed", "flushed", "retired", true},
		{"none", "complete", "closed", "flushed", "none", true},
		{"legacy", "complete", "closed", "flushed", "", false},
		{"unknown-offload", "complete", "closed", "flushed", "pending", false},
		{"offload-failed", "complete", "closed", "flushed", "failed", false},
		{"core-unavailable", "complete", "unavailable", "flushed", "retired", false},
		{"conntrack-failed", "complete", "closed", "failed", "none", false},
		{"partial", "partial", "unavailable", "flushed", "retired", false},
		{"failed", "failed", "failed", "failed", "failed", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cols := uint16(100)
			if test.offload == "retired" || test.name == "legacy" {
				cols = 40
			}
			var calls atomic.Int32
			wait, send, quit := reviewTerminalAtWidth(t, cols, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var body struct{ Confirm bool }
				if r.Method != "POST" || r.URL.Path != "/api/v1/router/connections/reset" || json.NewDecoder(r.Body).Decode(&body) != nil || !body.Confirm {
					t.Error("expected an explicitly confirmed router reset")
					w.WriteHeader(400)
					return
				}
				report := map[string]string{"status": test.status, "core": test.core, "conntrack": test.conntrack}
				if test.offload != "" {
					report["offload"] = test.offload
				}
				if err := json.NewEncoder(w).Encode(map[string]any{"data": report}); err != nil {
					t.Error(err)
				}
			})
			send("a")
			wait("Actions   ")
			send("/connections.reset-router\r\r")
			wait("Review   connections")
			send("connections.reset-router\r")
			title := "Request failed"
			if test.success {
				title = "Result"
			}
			wait(title + "   connections")
			wait(`"status": "` + test.status + `"`)
			wait(`"core": "` + test.core + `"`)
			wait(`"conntrack": "` + test.conntrack + `"`)
			offload := test.offload
			if offload == "" {
				offload = "unreported"
			} else {
				wait(`"offload": "` + offload + `"`)
			}
			if test.success {
				send("/nomatchingresult\r")
				wait("No matching lines")
			}
			wait("Core " + test.core)
			wait("Conntrack " + test.conntrack)
			wait("Offload " + offload)
			quit()
			if got := calls.Load(); got != 1 {
				t.Fatalf("confirmed reset sent %d requests", got)
			}
		})
	}
}

func TestAmbiguousResetUnderPTY(t *testing.T) {
	for _, key := range []string{"offload", "OFFLOAD"} {
		t.Run(key, func(t *testing.T) {
			var calls atomic.Int32
			wait, send, quit := reviewTerminalAtWidth(t, 40, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "POST" || r.URL.Path != "/api/v1/router/connections/reset" {
					t.Error("unexpected request during reset review")
				}
				fmt.Fprintf(w, `{"data":{"status":"complete","core":"closed","conntrack":"flushed","offload":"failed","%s":"retired"}}`, key)
			})
			send("a")
			wait("Actions   ")
			send("/connections.reset-router\r\r")
			wait("Review   connections")
			send("connections.reset-router\r")
			wait("Request failed   connections")
			wait("Offload ambiguous")
			wait(`"offload": "failed"`)
			wait(`"` + key + `": "retired"`)
			quit()
			if got := calls.Load(); got != 1 {
				t.Fatalf("confirmed reset sent %d requests", got)
			}
		})
	}
}
