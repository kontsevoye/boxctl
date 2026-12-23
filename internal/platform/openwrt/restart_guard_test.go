package openwrt

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func guardTestPlan() RestartGuardPlan {
	return RestartGuardPlan{Protected: []string{"br-lan"}, Trusted: []string{"br-lan", "br-local"}}
}

func guardTableJSON(comment string) []byte {
	data, _ := json.Marshal(map[string]any{"nftables": []any{map[string]any{"table": map[string]any{"family": "inet", "name": RestartGuardTable, "comment": comment}}}})
	return data
}

func missingGuardStep() runnerStep {
	return runnerStep{result: Result{ExitCode: 1, Stderr: []byte("No such file or directory")}}
}

func TestRestartGuardBoundaryWithoutExpiry(t *testing.T) {
	plan := guardTestPlan()
	body, err := RenderRestartGuard(plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"table inet boxctl_guard", "type ifname", "priority -10", "iifname @protected_lan oifname != @trusted_local counter drop"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in %s", want, body)
		}
	}
	// DNS to the router must be blocked before the local management exception.
	rest := body
	for _, rule := range []string{"hook prerouting priority -310", "iifname @protected_lan jump restarting", "meta l4proto { tcp, udp } th dport 53 counter drop", "fib daddr type { local, broadcast, multicast } return", "fib daddr oifname @trusted_local return", "meta l4proto { tcp, udp } counter drop", "hook forward"} {
		var ok bool
		if _, rest, ok = strings.Cut(rest, rule); !ok {
			t.Fatalf("missing or misplaced %q in %s", rule, body)
		}
	}
	for _, forbidden := range []string{"timeout", "expires", "gc-interval", "hook input", "hook output", "ip saddr", "ip6 saddr", "ct state established accept", "wan"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("unexpected %q in %s", forbidden, body)
		}
	}
	for _, name := range []string{"", "lo", "br-lan\"; drop", "interface-name-too-long"} {
		bad := guardTestPlan()
		bad.Protected = []string{name}
		if _, err := RenderRestartGuard(bad); err == nil {
			t.Errorf("accepted interface %q", name)
		}
	}
}

func TestRestartGuardAtomicInstallAndIdempotence(t *testing.T) {
	plan := guardTestPlan()
	owned := runnerStep{result: Result{Stdout: guardTableJSON(plan.comment())}}
	runner := &recordingRunner{steps: []runnerStep{missingGuardStep(), {}, {}, owned, owned}}
	for range 2 {
		if err := ApplyRestartGuard(context.Background(), runner, plan); err != nil {
			t.Fatal(err)
		}
	}
	if len(runner.commands) != 5 {
		t.Fatalf("commands = %+v", runner.commands)
	}
	if strings.Join(runner.commands[1].Args, " ") != "-c -f -" || strings.Join(runner.commands[2].Args, " ") != "-f -" || string(runner.commands[1].Stdin) != string(runner.commands[2].Stdin) {
		t.Fatal("install was not preflighted as one atomic transaction")
	}
}

func TestRestartGuardRejectsForeignAndFailedPreflight(t *testing.T) {
	for _, remove := range []bool{false, true} {
		runner := &recordingRunner{steps: []runnerStep{{result: Result{Stdout: guardTableJSON("owned by someone else")}}}}
		var err error
		if remove {
			err = RemoveRestartGuard(context.Background(), runner)
		} else {
			err = ApplyRestartGuard(context.Background(), runner, guardTestPlan())
		}
		if err == nil || !strings.Contains(err.Error(), "foreign") || len(runner.commands) != 1 {
			t.Fatalf("foreign table modified: %v %+v", err, runner.commands)
		}
	}
	runner := &recordingRunner{steps: []runnerStep{missingGuardStep(), {result: Result{ExitCode: 1, Stderr: []byte("unsupported timeout")}}}}
	if err := ApplyRestartGuard(context.Background(), runner, guardTestPlan()); err == nil || len(runner.commands) != 2 {
		t.Fatalf("failed preflight committed: %v %+v", err, runner.commands)
	}
}

func TestRestartGuardVerifiedRemoval(t *testing.T) {
	owned := runnerStep{result: Result{Stdout: guardTableJSON(guardTestPlan().comment())}}
	for _, remains := range []bool{false, true} {
		last := missingGuardStep()
		if remains {
			last = owned
		}
		runner := &recordingRunner{steps: []runnerStep{owned, {}, {}, last}}
		err := RemoveRestartGuard(context.Background(), runner)
		if (err != nil) != remains {
			t.Fatalf("remains=%v err=%v", remains, err)
		}
	}
	runner := &recordingRunner{steps: []runnerStep{missingGuardStep()}}
	if err := RemoveRestartGuard(context.Background(), runner); err != nil || len(runner.commands) != 1 {
		t.Fatalf("absent cleanup: %v", err)
	}
}

func TestRestartGuardRejectsConfiguredAndLiveOffload(t *testing.T) {
	for _, key := range []string{"flow_offloading", "flow_offloading_hw"} {
		runner := &recordingRunner{steps: []runnerStep{{result: Result{Stdout: []byte("config defaults\n option " + key + " '1'\n")}}}}
		if err := CheckRestartGuardSupport(context.Background(), runner); err == nil || len(runner.commands) != 1 {
			t.Fatalf("accepted %s: %v", key, err)
		}
	}
	for _, live := range []bool{false, true} {
		listing := `{"nftables":[]}`
		if live {
			listing = `{"nftables":[{"flowtable":{"family":"inet","table":"custom","name":"fast"}}]}`
		}
		runner := &recordingRunner{steps: []runnerStep{{result: Result{Stdout: []byte("config defaults\n option flow_offloading '0'\n option flow_offloading_hw '0'\n")}}, {result: Result{Stdout: []byte(listing)}}}}
		if err := CheckRestartGuardSupport(context.Background(), runner); (err != nil) != live {
			t.Fatalf("live=%v err=%v", live, err)
		}
	}
}

func TestRecoverRestartGuardAfterManagerCrash(t *testing.T) {
	plan := guardTestPlan()
	for _, legacy := range []bool{false, true} {
		comment, element := plan.comment(), `"br-lan"`
		if legacy {
			comment = legacyRestartGuardOwner + strings.TrimPrefix(comment, restartGuardOwner)
			element = `{"elem":{"val":"br-lan","timeout":300,"expires":5}}`
		}
		data := `{"nftables":[{"table":{"family":"inet","name":"boxctl_guard","comment":"` + comment + `"}},
			{"set":{"name":"protected_lan","elem":[` + element + `]}},
			{"set":{"name":"trusted_local","elem":["br-local","br-lan"]}}]}`
		live := runnerStep{result: Result{Stdout: []byte(data)}}
		runner := &recordingRunner{steps: []runnerStep{live, live, {}, {}, {result: Result{Stdout: guardTableJSON(plan.comment())}}}}
		got, err := RecoverRestartGuard(context.Background(), runner)
		if err != nil || got == nil || got.comment() != plan.comment() {
			t.Fatalf("legacy=%v plan=%+v err=%v", legacy, got, err)
		}
		if !legacy {
			if len(runner.commands) != 1 {
				t.Fatal("startup modified current protection")
			}
			continue
		}
		if len(runner.commands) != 5 {
			t.Fatal(runner.commands)
		}
		for _, cmd := range runner.commands[2:4] {
			body := string(cmd.Stdin)
			if !strings.HasPrefix(body, "delete table inet boxctl_guard\ntable inet boxctl_guard {") || strings.Contains(body, "timeout") || !strings.Contains(body, plan.comment()) {
				t.Fatalf("unsafe upgrade: %s", body)
			}
		}
	}
}

func TestRestartGuardReplacementFailureKeepsOldTable(t *testing.T) {
	old := guardTestPlan()
	next := guardTestPlan()
	next.Protected = append(next.Protected, "new-lan")
	runner := &recordingRunner{steps: []runnerStep{{result: Result{Stdout: guardTableJSON(old.comment())}}, {result: Result{ExitCode: 1}}}}
	if err := ApplyRestartGuard(context.Background(), runner, next); err == nil || len(runner.commands) != 2 || !strings.Contains(string(runner.commands[1].Stdin), next.comment()) || strings.Join(runner.commands[1].Args, " ") != "-c -f -" {
		t.Fatal("replacement was not a single preflight")
	}
}
