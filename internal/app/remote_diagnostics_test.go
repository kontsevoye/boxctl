package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
	"github.com/kontsevoye/boxctl/internal/ruleconvert"
	"github.com/kontsevoye/boxctl/internal/state"
	"github.com/kontsevoye/boxctl/internal/web"
)

func TestRemoteDoctorKeepsRawErrorsLocal(t *testing.T) {
	actions := newIsolatedActions(t, io.Discard)
	actions.probeRoutingIP = func(context.Context, openwrt.Runner) error { return errors.New("private-probe-output") }
	d := remoteDiagnostics{root: t.TempDir(), actions: actions}
	report := d.Doctor(t.Context())
	output, err := json.Marshal(report)
	if err != nil || report.OK || strings.Contains(string(output), "private-probe-output") || !strings.Contains(string(output), `"name":"ip-full","ok":false`) {
		t.Fatalf("unexpected report %s: %v", output, err)
	}
}

func TestRemoteFirewallInspectsActiveGeneration(t *testing.T) {
	old := completePrepared(engine.CapturePlan{TCP: engine.ProtocolCapture{Method: engine.CaptureTPROXY, Port: 7894}, UDP: engine.ProtocolCapture{Method: engine.CaptureTPROXY, Port: 7894}, LoopMark: 2})
	events := []string{}
	checked := []openwrt.GatewayPlan{}
	activation := testActivation(t, fakeGatewayController{events: &events, checkedPlans: &checked}, fakeDNSController{events: &events})
	// Attempt a writer during the core probe. A generation switch could
	// succeed here if readiness were checked outside the host transaction.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		lock, err := activation.Locks.Lock(ctx, "gateway-dns")
		if err == nil {
			t.Error("writer acquired generation during readiness probe")
			_ = lock.Unlock()
		} else if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("contending writer: %v", err)
		}
		_, _ = io.WriteString(w, `{"version":"v1.19.34","meta":true}`)
	}))
	defer server.Close()
	old.Controller.BaseURL = server.URL
	if err := activation.Activate(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	d := remoteDiagnostics{gateway: activation}
	report, err := d.Firewall(t.Context())
	if err != nil || !report.CoreReady || len(checked) != 1 || checked[0].TProxyPort != 7894 {
		t.Fatalf("diagnostic report %+v, checked %v, error %v", report, checked, err)
	}
	lock, err := activation.Locks.Lock(t.Context(), "gateway-dns")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	activation.mu.Lock()
	finished := make(chan error, 1)
	go func() { _, failure := d.Firewall(ctx); finished <- failure }()
	select {
	case err = <-finished:
	case <-time.After(time.Second):
		t.Error("inspection blocked behind the in-process writer past its deadline")
	}
	activation.mu.Unlock()
	if unlockErr := lock.Unlock(); unlockErr != nil {
		t.Fatal(unlockErr)
	}
	if !errors.Is(err, web.ErrUnavailable) || len(checked) != 1 {
		t.Fatalf("contended gateway report: %v", err)
	}
	if err := activation.removeActiveGatewayState(); err != nil {
		t.Fatal(err)
	}
	_, err = d.Firewall(t.Context())
	var public *web.PublicError
	if !errors.As(err, &public) || public.Code != "gateway_inactive" || len(checked) != 1 {
		t.Fatalf("missing active generation: %v", err)
	}
}

func TestDoctorInspectsConvertedSingBoxRulesOffline(t *testing.T) {
	root := t.TempDir()
	profile := state.ActiveProfile{Name: "offline", Engine: state.EngineSingBox}
	writeDoctorSingBoxFixture(t, root, profile, "1.14.8")
	file := filepath.Join(root, "configs", state.ProfileConfigName(profile))
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var lookups atomic.Int64
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		lookups.Add(1)
		return nil, errors.New("unexpected lookup")
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })
	data = []byte(strings.Replace(string(data), "1.1.1.1", "resolver.example.invalid", 1))
	content := strings.Replace(string(data), `"route":{`, `"route":{"rule_set":[{"type":"remote","tag":"sample","format":"binary","url":"convert:https://rules.example.invalid/native"}],`, 1)
	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	d := remoteDiagnostics{root: root, actions: newIsolatedActions(t, io.Discard)}
	report := d.Doctor(t.Context())
	if !report.OK || lookups.Load() != 0 {
		t.Fatalf("valid converted declaration: %+v, lookups=%d", report, lookups.Load())
	}
	if _, err := os.Stat(filepath.Join(root, ".boxctl", "rule-converter")); !os.IsNotExist(err) {
		t.Fatalf("unexpected converter state: %v", err)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(content, "convert:https://", "convert:file://", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if d.Doctor(t.Context()).OK {
		t.Fatal("accepted invalid converted URL")
	}
}

func TestOfflineConvertedRuleRequiresDownloadOutbound(t *testing.T) {
	doc := map[string]any{
		"outbounds": []any{map[string]any{"type": "direct"}},
		"route":     map[string]any{"rule_set": []any{map[string]any{"type": "remote", "tag": "sample", "url": "convert:https://rules.example.invalid/x"}}},
	}
	err := ruleconvert.NewSingBoxInspector().Patch(t.Context(), doc, ruleconvert.ProfileOptions{Target: "sing-box"})
	if err == nil || !strings.Contains(err.Error(), "could not determine") {
		t.Fatalf("unresolved detour: %v", err)
	}
}
