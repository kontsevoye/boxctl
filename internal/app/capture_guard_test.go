package app

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
	"github.com/kontsevoye/boxctl/internal/state"
)

type captureGuardRunner func(openwrt.Command) (openwrt.Result, error)

func (runner captureGuardRunner) Run(_ context.Context, cmd openwrt.Command) (openwrt.Result, error) {
	return runner(cmd)
}

func TestCaptureGuardPersistsUnionThroughRejectedFlowtable(t *testing.T) {
	activation := testActivation(t, fakeGatewayController{}, fakeDNSController{})
	first := openwrt.DefaultGatewayPlan(openwrt.ModeTPROXY)
	second := first
	second.BlockDoT = true
	second.DNSMode = openwrt.DNSRedirect
	if err := activation.saveGuardPlans([]openwrt.GatewayPlan{first}); err != nil {
		t.Fatal(err)
	}
	activation.guard = &captureGuard{file: filepath.Join(t.TempDir(), "boot.nft"), owner: "fixture",
		runner: captureGuardRunner(func(cmd openwrt.Command) (openwrt.Result, error) {
			switch strings.Join(cmd.Args, " ") {
			case "-j -t list table inet boxctl_capture_guard", "-j -t list table inet boxctl_capture_replies":
				return openwrt.Result{ExitCode: 1, Stderr: []byte("No such file or directory")}, nil
			case "-j -a list flowtables":
				return openwrt.Result{Stdout: []byte(`{"nftables":[{"flowtable":{"family":"inet","table":"custom","name":"ft","handle":7}}]}`)}, nil
			}
			t.Fatalf("unexpected mutation: %v", cmd)
			return openwrt.Result{}, nil
		}),
	}
	for _, commit := range []bool{false, true} {
		if err := activation.protect(context.Background(), &second, commit); err == nil || !strings.Contains(err.Error(), "unmanaged nft flowtable") {
			t.Fatalf("commit %t: %v", commit, err)
		}
		plans, err := activation.loadGuardPlans(context.Background())
		if err != nil || len(plans) != 2 || plans[0].BlockDoT || !plans[1].BlockDoT {
			t.Fatalf("lost transition coverage after commit=%t (plans=%d, err=%v)", commit, len(plans), err)
		}
	}
}

func TestCaptureGuardDisableRecoversAfterFragmentRemoval(t *testing.T) {
	var flushed bool
	guard := captureGuard{file: filepath.Join(t.TempDir(), "missing"), owner: "fixture",
		runner: captureGuardRunner(func(cmd openwrt.Command) (openwrt.Result, error) {
			switch strings.Join(cmd.Args, " ") {
			case "-j -t list table inet boxctl_capture_guard", "-j -t list table inet boxctl_capture_replies":
				return openwrt.Result{ExitCode: 1, Stderr: []byte("No such file or directory")}, nil
			case "-j -t list table inet fw4":
				return openwrt.Result{Stdout: []byte(`{"nftables":[{"chain":{"table":"fw4","name":"boxctl_guard_forward","comment":"fixture"}},{"set":{"table":"fw4","name":"boxctl_guard_capture4","comment":"fixture"}}]}`)}, nil
			case "-f -":
				flushed = string(cmd.Stdin) == "flush chain inet fw4 boxctl_guard_forward\ndelete chain inet fw4 boxctl_guard_forward\ndelete set inet fw4 boxctl_guard_capture4\n"
				return openwrt.Result{}, nil
			default:
				return openwrt.Result{}, errors.New("unexpected command")
			}
		}),
	}
	if err := guard.apply(context.Background(), nil); err != nil || !flushed {
		t.Fatalf("orphan boot chain: flushed=%t err=%v", flushed, err)
	}
}

type recordingCaptureProtector struct{ *lifecycleFake }

func (a recordingCaptureProtector) ProtectStart(context.Context) error { return nil }
func (a recordingCaptureProtector) PrepareCapture(context.Context, engine.PreparedCore) error {
	a.event("stage-target")
	return nil
}
func (a recordingCaptureProtector) CommitCapture(context.Context) error { return nil }

func TestRejectedLegacyLeaseKeepsPreviousClassification(t *testing.T) {
	for _, switching := range []bool{false, true} {
		lifecycle, core, guard := guardedLifecycle(t)
		lifecycle.Activation = recordingCaptureProtector{core}
		guard.beginErr = errors.New("offload active")
		ctx := panelRestart(context.Background(), "panel")
		var err error
		if switching {
			_, err = lifecycle.SwitchPrepared(ctx, core.prepared, func() error { return nil })
		} else {
			_, err = lifecycle.ReconfigurePrepared(ctx, core.prepared, nil)
		}
		if err == nil || !slices.Equal(core.events, []string{"guard-install"}) {
			t.Fatalf("switch=%t events=%v err=%v", switching, core.events, err)
		}
	}
}

func allowSyntheticGuard(t *testing.T, a *OpenWrtActivation) {
	t.Helper()
	a.guard = &captureGuard{file: filepath.Join(t.TempDir(), "boot.nft"), owner: "fixture", runner: captureGuardRunner(func(c openwrt.Command) (openwrt.Result, error) {
		switch strings.Join(c.Args, " ") {
		case "-j -t list table inet boxctl_capture_guard", "-j -t list table inet boxctl_capture_replies":
			return openwrt.Result{ExitCode: 1, Stderr: []byte("no such file")}, nil
		case "-j -a list flowtables", "-j -t list table inet fw4":
			return openwrt.Result{Stdout: []byte(`{"nftables":[]}`)}, nil
		case "-f -", "-c -f -":
			return openwrt.Result{}, nil
		}
		return openwrt.Result{}, errors.New("unexpected fixture command")
	})}
}

func TestHotplugReplacesOnlyPreviousTopology(t *testing.T) {
	events := []string{}
	a := testActivation(t, fakeGatewayController{events: &events}, fakeDNSController{events: &events})
	allowSyntheticGuard(t, a)
	prepared := completePrepared(engine.CapturePlan{TCP: engine.ProtocolCapture{Method: engine.CaptureTPROXY, Port: 7894}, UDP: engine.ProtocolCapture{Method: engine.CaptureTPROXY, Port: 7894}, LoopMark: 2})
	_, active, err := a.buildPlanAndState(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	active.Plan.IncludeInterfaces = []string{"previous-lan"}
	active.AutoDetectLAN = true
	active.Plan.ExcludeInterfaces = []string{"previous-wan"}
	active.AutoDetectWAN = true
	if err := a.saveActiveGatewayState(active); err != nil {
		t.Fatal(err)
	}
	staged := active.Plan
	staged.IncludeInterfaces = []string{"target-lan"}
	if err := a.saveGuardPlans([]openwrt.GatewayPlan{active.Plan, staged}); err != nil {
		t.Fatal(err)
	}
	if err := a.Reconcile(context.Background(), prepared); err != nil {
		t.Fatal(err)
	}
	applied, err := a.loadActiveGatewayState()
	if err != nil || !slices.Equal(applied.Plan.IncludeInterfaces, []string{"br-lan"}) || !slices.Contains(applied.Plan.ExcludeInterfaces, "eth1") {
		t.Fatalf("hotplug active=%+v err=%v", applied.Plan, err)
	}
	plans, err := a.loadGuardPlans(context.Background())
	if err != nil || len(plans) != 2 || !reflect.DeepEqual(plans[0], staged) || !reflect.DeepEqual(plans[1], applied.Plan) {
		t.Fatalf("hotplug plans=%+v err=%v", plans, err)
	}
}

func TestRollbackUsesPublishedGatewayDespiteNewSavedSettings(t *testing.T) {
	ctx := context.Background()
	events := []string{}
	applied := []openwrt.GatewayPlan{}
	a := testActivation(t, fakeGatewayController{events: &events, appliedPlans: &applied}, fakeDNSController{events: &events})
	allowSyntheticGuard(t, a)
	prepared := completePrepared(engine.CapturePlan{TCP: engine.ProtocolCapture{Method: engine.CaptureTPROXY, Port: 7894}, UDP: engine.ProtocolCapture{Method: engine.CaptureTPROXY, Port: 7894}, LoopMark: 2})
	if err := a.Activate(ctx, prepared); err != nil {
		t.Fatal(err)
	}
	previous, err := a.loadActiveGatewayState()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.State.SaveSettings(settingsRelativePath, state.Settings{"OPERATING_MODE": "server", "PROXY_MODE": "tun", "INTERFACE_MODE": "explicit", "INCLUDED_INTERFACES": "new-lan", "BYPASS_DPORTS": "tcp:2053"}); err != nil {
		t.Fatal(err)
	}
	candidate, err := a.buildPlan(ctx, prepared)
	if err != nil || candidate.Mode != openwrt.ModeTUN || previous.Plan.Mode == candidate.Mode || !slices.Equal(candidate.IncludeInterfaces, []string{"new-lan"}) || !slices.Contains(candidate.BypassTCPPorts, 2053) || reflect.DeepEqual(candidate, previous.Plan) {
		t.Fatalf("changed settings did not create an alternate plan: %+v, %v", candidate, err)
	}
	old, err := (&Lifecycle{Activation: a}).snapshotRollbackGateway(ctx)
	if err != nil {
		t.Fatal(err)
	}
	recovery := context.WithValue(ctx, rollbackGatewayKey{}, old)
	if err := a.PrepareCapture(recovery, prepared); err != nil {
		t.Fatal(err)
	}
	if err := a.Activate(recovery, prepared); err != nil {
		t.Fatal(err)
	}
	if err := a.CommitCapture(recovery); err != nil {
		t.Fatal(err)
	}
	plans, err := a.loadGuardPlans(context.Background())
	if len(applied) != 2 || err != nil || len(plans) != 1 || !reflect.DeepEqual(previous.Plan, plans[0]) || !reflect.DeepEqual(applied[1], previous.Plan) {
		t.Fatalf("rollback failed to restore exact pre-update plan: %v", err)
	}
}

func TestExplicitGuardRestoreUsesActiveGatewayInSavedServerMode(t *testing.T) {
	ctx := context.Background()
	events := []string{}
	a := testActivation(t, fakeGatewayController{events: &events}, fakeDNSController{events: &events})
	allowSyntheticGuard(t, a)
	prepared := completePrepared(engine.CapturePlan{TCP: engine.ProtocolCapture{Method: engine.CaptureTPROXY, Port: 7894}, UDP: engine.ProtocolCapture{Method: engine.CaptureTPROXY, Port: 7894}, LoopMark: 2})
	if err := a.Activate(ctx, prepared); err != nil {
		t.Fatal(err)
	}
	if err := a.State.SaveSettings(settingsRelativePath, state.Settings{"OPERATING_MODE": "server"}); err != nil {
		t.Fatal(err)
	}
	if err := a.State.RemoveRegular(captureGuardSnapshot); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(a.guard.file); err != nil {
		t.Fatal(err)
	}
	actions := newIsolatedActions(t, io.Discard)
	actions.getenv = func(key string) string {
		if key == "BOXCTL_ROOT" {
			return a.State.Root
		}
		return ""
	}
	actions.buildOneShot = func(string, openwrt.Runner) (*oneShotRuntime, error) {
		return &oneShotRuntime{Preparer: &fakePreparer{}, Activation: a}, nil
	}
	if err := actions.Firewall(ctx, "guard-restore"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.State.Read(captureGuardSnapshot); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.guard.file); err != nil {
		t.Fatal(err)
	}
}
