//go:build darwin || linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kontsevoye/boxctl/internal/app"
	"github.com/kontsevoye/boxctl/internal/localpanel"
	"github.com/kontsevoye/boxctl/internal/web"

	"charm.land/cvt"
	"github.com/charmbracelet/x/ansi"
	"github.com/creack/pty"
)

// Run the normal CLI entry point in a child with a controlling terminal. The
// loopback server records what went over HTTP independently of screen output.
func TestPanelTUIUnderPTY(t *testing.T) {
	if os.Getenv("BOXCTL_PTY_CHILD") == "1" {
		os.Args = []string{os.Args[0], "tui"}
		main()
		return
	}
	var mu sync.Mutex
	var writes []string
	streamClosed := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/auth/login" && r.Method == "POST" {
			var login struct{ Password string }
			if err := json.NewDecoder(r.Body).Decode(&login); err != nil || login.Password != "fixture-password" {
				t.Error("bad login")
				w.WriteHeader(401)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "boxctl_session", Value: "test-session", Path: "/"})
			fmt.Fprint(w, `{"data":{"authenticated":true,"csrfToken":"test-csrf"}}`)
			return
		}
		c, err := r.Cookie("boxctl_session")
		if err != nil || c.Value != "test-session" {
			t.Error("missing session")
			w.WriteHeader(401)
			return
		}
		if r.Method != "GET" {
			if r.Header.Get("X-CSRF-Token") != "test-csrf" {
				t.Error("missing csrf")
				w.WriteHeader(403)
				return
			}
			mu.Lock()
			writes = append(writes, r.Method+" "+r.URL.Path)
			mu.Unlock()
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/status":
			fmt.Fprint(w, `{"data":{"healthy":true,"version":"pty-fixture","core":{"name":"mihomo","state":"running"},"restartRequired":true}}`)
		case "GET /api/v1/backups/export":
			if r.URL.Query().Get("includeProviderCaches") != "true" {
				t.Error("missing component selection")
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0, 1, 2})
		case "GET /api/v1/core/dashboard":
			fmt.Fprint(w, `{"data":{"mode":"rule","traffic":"dashboard-snapshot"}}`)
		case "GET /api/v1/core/dashboard/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: dashboard\ndata: {\"mode\":\"rule\",\"traffic\":\"stream-sample\"}\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			close(streamClosed)
		case "DELETE /api/v1/core/connections":
			w.WriteHeader(204)
		case "POST /api/v1/router/connections/reset":
			var confirm struct{ Confirm bool }
			if err := json.NewDecoder(r.Body).Decode(&confirm); err != nil || !confirm.Confirm {
				t.Error("missing router reset confirmation")
			}
			fmt.Fprint(w, `{"data":{"status":"partial","core":"closed","conntrack":"flushed","offload":"failed"}}`)
		case "PUT /api/v1/core/proxies":
			var v struct{ Group, Proxy string }
			if err := json.NewDecoder(r.Body).Decode(&v); err != nil || v.Group != "group-one" || v.Proxy != "proxy-two" {
				t.Errorf("wrong proxy selection: %+v, %v", v, err)
			}
			w.WriteHeader(409)
			fmt.Fprint(w, `{"error":{"code":"fixture_conflict","message":"Selection changed on the panel"}}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	password := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(password, []byte("fixture-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	wait, send, quit := panelTerminal(t, server.URL, password)
	openAction := func(id string) {
		t.Helper()
		wait("Actions   ")
		send("/\x15" + id + "\r\r")
	}

	wait("mihomo running")
	wait("restart required")
	send("a")
	openAction("passkeys.register")
	wait(server.URL + "/settings?section=passkeys")
	send("a")
	openAction("backups.export")
	wait("Form   backups.export")
	archive := filepath.Join(t.TempDir(), "export.bin")
	send("\ttrue\t\t" + archive + "\x13")
	wait("Saved 3 bytes")
	if data, err := os.ReadFile(archive); err != nil || string(data) != "\x00\x01\x02" {
		t.Fatalf("export: %v, %v", data, err)
	}
	send("a")
	openAction("dashboard.get")
	wait("dashboard-snapshot")
	send("w")
	wait("stream-sample")
	send("/traffic\r")
	wait("Filter: traffic")
	send("w")
	wait("Stream paused.")
	select {
	case <-streamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("stream request still open")
	}
	send("a")
	openAction("connections.reset-router")
	wait("Review   connections.reset-router")
	send("connections.close-all\r")
	wait("Confirmation must match")
	send("\x1b")
	wait("Actions   ")
	mu.Lock()
	count := len(writes)
	mu.Unlock()
	if count != 0 {
		t.Fatalf("cancelled review sent %d mutations", count)
	}

	openAction("connections.close-all")
	wait("Review   connections.close-all")
	send("connections.close-all\r")
	wait("Result   connections.close-all")
	send("a")
	openAction("connections.reset-router")
	wait("Review   connections.reset-router")
	send("connections.reset-router\r")
	wait("Request failed   connections.reset-router")
	wait(`"status": "partial"`)
	wait(`"core": "closed"`)
	wait(`"conntrack": "flushed"`)
	wait(`"offload": "failed"`)

	send("a")
	openAction("groups.select")
	wait("Form   groups.select")
	send("group-one\tproxy-two\x13")
	wait("Review   groups.select")
	wait("proxy-two")
	send("\r")
	wait("Request failed")
	wait("Selection changed on the panel")
	send("e")
	wait("Form   groups.select")
	wait("group-one")
	send("\x1b")
	wait("Actions   ")
	quit()

	mu.Lock()
	defer mu.Unlock()
	want := "DELETE /api/v1/core/connections,POST /api/v1/router/connections/reset,PUT /api/v1/core/proxies"
	if got := strings.Join(writes, ","); got != want {
		t.Fatalf("requests %q, want %q", got, want)
	}
}

func panelTerminal(t *testing.T, origin, password string, hidden ...string) (wait func(string), send func(string), quit func()) {
	t.Helper()
	return panelTerminalAtWidth(t, 100, origin, password, hidden...)
}

func panelTerminalAtWidth(t *testing.T, cols uint16, origin, password string, hidden ...string) (wait func(string), send func(string), quit func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)

	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPanelTUIUnderPTY$")
	cmd.Env = append(os.Environ(), "BOXCTL_PTY_CHILD=1", "BOXCTL_URL="+origin, "BOXCTL_PASSWORD_FILE="+password, "BOXCTL_CA_FILE=", "TERM=xterm-256color")
	const rows = 24
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: rows, Cols: cols})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	terminal := cvt.NewSafeEmulator(int(cols), rows)
	go func() { _, _ = io.Copy(master, terminal) }()
	go func() { _, _ = io.Copy(terminal, master) }()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = master.Close()
		_ = terminal.Close()
	})

	wait = func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		var screen string
		for time.Now().Before(deadline) {
			screen = ansi.Strip(terminal.Render())
			for _, secret := range hidden {
				if strings.Contains(screen, secret) {
					t.Fatalf("private test value displayed while waiting for %q", want)
				}
			}
			if strings.Contains(screen, want) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("waiting for %q, screen:\n%s", want, screen)
	}
	send = func(keys string) {
		t.Helper()
		if _, err := io.WriteString(master, keys); err != nil {
			t.Fatal(err)
		}
	}
	quit = func() {
		t.Helper()
		send("q")
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("TUI failed to quit")
		}
	}
	return
}

func TestLocalTUIUnderPTY(t *testing.T) {
	root, err := os.MkdirTemp("", "boxctl-tui-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	t.Setenv("BOXCTL_ROOT", root)
	credentials, err := app.NewCredentialStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := credentials.SetPassword("unused router fixture password"); err != nil {
		t.Fatal(err)
	}
	const origin = "https://boxctl.lan"
	handler, err := web.NewHandler(web.Config{PublicOrigin: origin}, web.Services{
		Credentials: credentials, AdminSetup: credentials, SessionSecrets: credentials, Status: localTUIStatus{},
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := localpanel.Listen(localpanel.SocketPath(filepath.Join(root, ".boxctl")))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler: handler,
		BaseContext: func(net.Listener) context.Context {
			return web.LocalPanelContext(t.Context(), origin)
		},
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	wait, send, quit := panelTerminal(t, "", "")
	wait("router-socket-fixture")
	send("a")
	wait("Actions")
	quit()
}

type localTUIStatus struct{}

func (localTUIStatus) Status(context.Context) (web.StatusSnapshot, error) {
	return web.StatusSnapshot{Version: "router-socket-fixture"}, nil
}

func TestSetupTUIUnderPTY(t *testing.T) {
	created := make(chan bool, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/v1/setup" {
			t.Errorf("unexpected setup request: %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		switch r.Method {
		case "GET":
			fmt.Fprint(w, `{"data":{"required":true,"available":true}}`)
		case "POST":
			var v struct{ Password string }
			if err := json.NewDecoder(r.Body).Decode(&v); err != nil || v.Password != "private-bootstrap" {
				t.Error("wrong bootstrap password")
			}
			created <- true
			fmt.Fprint(w, `{"data":{"required":false,"configured":true}}`)
		default:
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(405)
		}
	}))
	t.Cleanup(server.Close)
	wait, send, quit := panelTerminal(t, server.URL, "", "private-bootstrap")
	wait("Status   setup.status")
	send("a")
	wait("Actions   3 of 3")
	send("/auth.passkey\r\r")
	wait(server.URL + "/login")
	send("a")
	wait("Actions   ")
	send("/\x15setup.initialize\r\r")
	wait("Form   setup.initialize")
	send("\t" + `{"PaSsWoRd":"private-bootstrap"}`)
	wait("********")
	send("\x13")
	wait("Review   setup.initialize")
	wait("[hidden]")
	send("setup.initialize\r")
	wait(`"required": false`)
	select {
	case <-created:
	default:
		t.Fatal("setup was not sent")
	}
	quit()
}
