package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kontsevoye/boxctl/internal/app"
	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
	"github.com/kontsevoye/boxctl/internal/state"
	"github.com/kontsevoye/boxctl/internal/web"
)

// Stand in for the UCI executable only. The real panel handler, state lock,
// revision checks and ManagementUCI read/commit/read-back path remain in use.
type guardUCI struct{ saved, staged string }

func (u *guardUCI) Run(_ context.Context, c openwrt.Command) (openwrt.Result, error) {
	if c.Name != "uci" || len(c.Args) < 2 {
		return openwrt.Result{}, errors.New("unexpected fixture command")
	}
	verb, arg := c.Args[len(c.Args)-2], c.Args[len(c.Args)-1]
	switch verb {
	case "export":
		return openwrt.Result{Stdout: []byte("package boxctl\nconfig boxctl 'main'\n option capture_guard '" + u.saved + "'\n")}, nil
	case "changes":
	case "set":
		if arg == "boxctl.main=boxctl" {
			break
		}
		v, ok := strings.CutPrefix(arg, "boxctl.main.capture_guard=")
		if !ok {
			return openwrt.Result{}, errors.New("unexpected UCI assignment")
		}
		u.staged = v
	case "commit":
		u.saved = u.staged
	default:
		return openwrt.Result{}, errors.New("unexpected fixture operation")
	}
	return openwrt.Result{}, nil
}

type callTool func(name string, args map[string]any, wantError bool) json.RawMessage

var ambiguousResets = []struct{ marker, raw string }{
	{"fixture-duplicate", `{"status":"complete", "core":"closed","conntrack":"flushed","offload":"failed","offload":"retired"}`},
	{"fixture-alias", `{"status":"complete","core":"closed","conntrack":"flushed","offload":"failed","Offload":"retired"}`},
	{"fixture-status", `{"status":"failed","status":"complete","core":"closed","conntrack":"flushed","offload":"none"}`},
}

// Keep auth, CSRF and dispatch in the real handler. Adapt only its response
// bytes to represent older panels or keys a Go response struct cannot emit.
func serveResetFixture(handler http.Handler, w http.ResponseWriter, r *http.Request) {
	record := httptest.NewRecorder()
	handler.ServeHTTP(record, r)
	for key, values := range record.Header() {
		w.Header()[key] = values
	}
	w.Header().Del("Content-Length")
	w.WriteHeader(record.Code)
	body := bytes.Replace(record.Body.Bytes(), []byte(`,"offload":""`), nil, 1)
	for _, report := range ambiguousResets {
		if bytes.Contains(body, []byte(`"offload":"`+report.marker+`"`)) {
			body = []byte(`{"data":` + report.raw + `}`)
			break
		}
	}
	_, _ = w.Write(body)
}

func addGuardFixture(t *testing.T, services *web.Services, store state.Store) func(callTool, func() int64) {
	t.Helper()
	runner := &guardUCI{saved: "enforce"}
	services.ManagementSettings = &app.ManagementSettingsService{UCI: openwrt.ManagementUCI{Runner: runner, TempDir: t.TempDir()}, Active: openwrt.ManagementConfig{CaptureGuard: "enforce"}, State: store}
	retired := web.RouterResetResult{Status: "complete", Core: "closed", Conntrack: "flushed", Offload: "retired"}
	absent := web.RouterResetResult{Status: "complete", Core: "closed", Conntrack: "flushed", Offload: "none"}
	outcomes := []web.RouterResetResult{
		{Status: "partial", Core: "closed", Conntrack: "flushed", Offload: "failed"},
		{Status: "partial", Core: "closed", Conntrack: "failed", Offload: "retired"},
		{Status: "failed", Core: "failed", Conntrack: "failed", Offload: "failed"},
		retired,
		absent,
		// Preserve the raw report and flag a panel that contradicts its component result.
		{Status: "complete", Core: "closed", Conntrack: "flushed", Offload: "failed"},
		{Status: "complete", Core: "closed", Conntrack: "flushed"},
		{Status: "complete", Core: "closed", Conntrack: "flushed", Offload: "unknown"},
		{Status: "complete", Core: "unavailable", Conntrack: "flushed", Offload: "retired"},
		{Status: "complete", Core: "closed", Conntrack: "failed", Offload: "none"},
	}
	responses := slices.Clone(outcomes)
	for _, report := range ambiguousResets {
		responses = append(responses, web.RouterResetResult{Status: "complete", Core: "closed", Conntrack: "flushed", Offload: report.marker})
	}
	var resets atomic.Int64
	services.ResetRouterConnections = func(context.Context) web.RouterResetResult {
		index := resets.Add(1) - 1
		if index >= int64(len(responses)) {
			t.Error("unexpected extra router reset")
			return web.RouterResetResult{Status: "failed"}
		}
		return responses[index]
	}
	return func(call callTool, requestCount func() int64) {
		t.Helper()
		if resets.Load() != 0 {
			t.Fatal("router reset occurred without separate confirmation")
		}
		for i, want := range outcomes {
			failed := want != retired && want != absent
			before := requestCount()
			raw := call("connections_reset_router", map[string]any{"confirm": true}, failed)
			if requestCount() != before+1 {
				t.Fatal("interpreting the reset result issued additional HTTP requests")
			}
			if failed {
				var envelope struct {
					Data  json.RawMessage
					Error string
				}
				if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Error == "" {
					t.Fatal("router reset lost its error")
				}
				raw = envelope.Data
			}
			var got web.RouterResetResult
			if err := json.Unmarshal(raw, &got); err != nil || got != want || resets.Load() != int64(i+1) {
				t.Fatalf("router reset returned %+v, want %+v (%v)", got, want, err)
			}
			if want.Offload == "" && bytes.Contains(raw, []byte(`"offload"`)) {
				t.Fatal("legacy reset must preserve the absence of offload evidence")
			}
		}
		for i, want := range ambiguousResets {
			before := requestCount()
			raw := call("connections_reset_router", map[string]any{"confirm": true}, true)
			var envelope struct {
				Data      json.RawMessage
				Error     string
				RawReport string
			}
			if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Error == "" || string(envelope.Data) != "null" || envelope.RawReport != want.raw {
				t.Fatal("ambiguous reset lost the original report or error")
			}
			if requestCount() != before+1 || resets.Load() != int64(len(outcomes)+i+1) {
				t.Fatal("interpreting ambiguous data issued an additional request")
			}
		}
		var current web.ManagementSettings
		if err := json.Unmarshal(call("management_get", nil, false), &current); err != nil || current.CaptureGuard != "enforce" || current.Revision == "" {
			t.Fatal("missing initial saved guard")
		}
		write := map[string]any{"publicOrigin": "", "allowedHosts": "", "tlsCertificate": "", "tlsKey": "", "revision": current.Revision, "captureGuard": "off"}
		raw := call("management_update", write, false)
		if err := json.Unmarshal(raw, &current); err != nil || current.CaptureGuard != "off" || !current.RestartRequired || current.Revision == write["revision"] {
			t.Fatal("guard update did not persist")
		}
		write["revision"] = current.Revision
		delete(write, "captureGuard")
		call("management_update", write, false)
		if got := call("management_get", nil, false); !bytes.Contains(got, []byte(`"captureGuard":"off"`)) {
			t.Fatal("omitting captureGuard changed saved policy")
		}
	}
}
