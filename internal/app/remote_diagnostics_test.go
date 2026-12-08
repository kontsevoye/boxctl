package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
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
	server, prepared := readyController(t)
	defer server.Close()
	activation := &fakeActivation{activePrepared: prepared}
	d := remoteDiagnostics{gateway: activation}
	report, err := d.Firewall(t.Context())
	if err != nil || !report.OK || !report.CoreReady || activation.diagnosed != 1 || activation.activated != 0 || activation.deactivated != 0 || activation.reconciled != 0 {
		t.Fatalf("diagnostic report %+v, error %v", report, err)
	}
	activation.activeErr = fs.ErrNotExist
	_, err = d.Firewall(t.Context())
	var public *web.PublicError
	if !errors.As(err, &public) || public.Code != "gateway_inactive" || activation.diagnosed != 1 {
		t.Fatalf("missing active generation: %v", err)
	}
}
