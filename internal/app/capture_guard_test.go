package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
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
			case "-j list table inet boxctl_capture_guard":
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
		plans, err := activation.loadGuardPlans()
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
			case "-j list table inet boxctl_capture_guard":
				return openwrt.Result{ExitCode: 1, Stderr: []byte("No such file or directory")}, nil
			case "-j list chains inet":
				return openwrt.Result{Stdout: []byte(`{"nftables":[{"chain":{"table":"fw4","name":"boxctl_guard_forward","comment":"fixture"}}]}`)}, nil
			case "-f -":
				flushed = string(cmd.Stdin) == "flush chain inet fw4 boxctl_guard_forward\n"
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
