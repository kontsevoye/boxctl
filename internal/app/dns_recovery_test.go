package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/state"
)

func dnsIncident(t *testing.T) (*Lifecycle, *lifecycleFake) {
	t.Helper()
	p := prepareLifecycleOwnedRuntime(t, t.TempDir())
	p.Capture.DNS.Enabled = true
	h := engine.HealthStatus{Running: true, ControllerReady: true, PID: 42}
	fake := &lifecycleFake{prepared: p, health: h}
	l := &Lifecycle{Preparer: fake, Core: fake, Activation: fake, MonitorInterval: 5 * time.Millisecond, ReadyTimeout: 15 * time.Millisecond, ReadyPollInterval: time.Millisecond,
		snap: LifecycleSnapshot{State: LifecycleRunning, Prepared: p, Health: h, StartedAt: time.Now().Add(-time.Hour)}}
	l.defaults()
	t.Cleanup(func() { engine.CleanupPreparedRuntime(l.Snapshot().Prepared) })
	return l, fake
}

func TestMihomoDNSIncidentStatus(t *testing.T) {
	l, _ := dnsIncident(t)
	profiles, err := state.NewProfileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	service := StatusService{Lifecycle: l, Profiles: profiles}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	done := make(chan struct{})
	go func() { defer close(done); l.Monitor(ctx) }()
	defer func() { cancel(); <-done }()
	for {
		status, err := service.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if status.Core.State == "recovering" {
			if status.Healthy || status.Core.LastError == "" || !status.Core.Since.IsZero() {
				t.Fatalf("after sustained DNS failure: healthy=%v error=%q since=%v", status.Healthy, status.Core.LastError, status.Core.Since)
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("monitor did not stop unhealthy core")
		case <-time.After(time.Millisecond):
		}
	}
}

func triggerDNSFailure(t *testing.T, l *Lifecycle, m *coreMonitor) {
	t.Helper()
	for range l.ControllerFailures {
		m.tick(t.Context(), l, time.Now())
	}
	if l.Snapshot().State != LifecycleRecovering {
		t.Fatalf("expected recovery, got %s", l.Snapshot().State)
	}
	t.Cleanup(m.discard)
}

func TestDNSMonitorTransientAndGeneration(t *testing.T) {
	l, f := dnsIncident(t)
	var m coreMonitor
	for range 2 {
		m.tick(t.Context(), l, time.Now())
	}
	f.health.DNSReady = true
	m.tick(t.Context(), l, time.Now())
	f.health.DNSReady = false
	for range 2 {
		m.tick(t.Context(), l, time.Now())
	}
	l.snap.StartedAt = time.Now()
	m.tick(t.Context(), l, time.Now())
	if len(f.events) != 0 || m.failures != 1 {
		t.Fatalf("failures=%d events=%v", m.failures, f.events)
	}
}

func TestDNSMonitorRetryAndFlapping(t *testing.T) {
	l, f := dnsIncident(t)
	l.Activation = recordingCaptureProtector{f}
	var m coreMonitor
	triggerDNSFailure(t, l, &m)
	spare := m.spare
	engine.CleanupPreparedRuntime(f.prepared)
	m.tick(t.Context(), l, m.next.Add(-time.Millisecond))
	if !slices.Equal(f.events, []string{"gateway-deactivate", "core-stop"}) {
		t.Fatal(f.events)
	}
	// First attempt fails before activation, second restores the exact runtime.
	m.tick(t.Context(), l, m.next)
	if !slices.Equal(f.events[2:], []string{"stage-target", "core-start", "gateway-deactivate", "core-stop"}) || m.attempts != 1 {
		t.Fatal(f.events)
	}
	f.health.DNSReady = true
	m.tick(t.Context(), l, m.next)
	s := l.Snapshot()
	if s.State != LifecycleRunning || s.LastError != "" || !s.Health.DNSReady || !slices.Equal(f.events[6:], []string{"stage-target", "core-start", "gateway-activate"}) {
		t.Fatal(s.State, f.events)
	}
	assertLifecycleRuntimeRemoved(t, spare)
	// A briefly working replacement does not reset the restart budget.
	m.tick(t.Context(), l, time.Now())
	f.health.DNSReady = false
	triggerDNSFailure(t, l, &m)
	if m.attempts != 2 {
		t.Fatal(m.attempts)
	}
	m.tick(t.Context(), l, m.next)
	if l.Snapshot().State != LifecycleFailed || !strings.Contains(l.Snapshot().recoveryMessage, "exhausted") {
		t.Fatal(l.Snapshot().State)
	}
}

func TestDNSMonitorPersistentFailure(t *testing.T) {
	l, f := dnsIncident(t)
	var m coreMonitor
	triggerDNSFailure(t, l, &m)
	spare := m.spare
	for i, delay := range dnsRetryDelays {
		if left := time.Until(m.next); left > delay || left < delay-time.Second {
			t.Fatalf("delay %v", left)
		}
		m.tick(t.Context(), l, m.next)
		if m.attempts != i+1 {
			t.Fatal(m.attempts)
		}
	}
	assertLifecycleRuntimeRemoved(t, spare)
	m.tick(t.Context(), l, time.Now().Add(time.Hour))
	s := l.Snapshot()
	if s.State != LifecycleFailed || s.Health.Running || s.LastError == "" || len(f.events) != 11 || slices.Contains(f.events, "gateway-activate") {
		t.Fatal(s.State, f.events)
	}
}

func TestDNSMonitorCancel(t *testing.T) {
	for _, action := range []string{"stop", "switch", "shutdown", "guard", "busy"} {
		t.Run(action, func(t *testing.T) {
			l, f := dnsIncident(t)
			var m coreMonitor
			triggerDNSFailure(t, l, &m)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch action {
			case "stop":
				if err := l.Stop(ctx); err != nil {
					t.Fatal(err)
				}
			case "switch":
				changed, err := l.SwitchPrepared(ctx, engine.PreparedCore{Engine: state.EngineSingBox}, func() error { return nil })
				if changed || err != nil {
					t.Fatal(changed, err)
				}
			case "shutdown":
				cancel()
			case "guard":
				g := &restartGuardFake{core: f}
				g.status.Active = true
				l.RestartGuard = g
			case "busy":
				l.opMu.Lock()
				defer l.opMu.Unlock()
			}
			m.tick(ctx, l, m.next)
			if len(f.events) != 2 || m.attempts != 0 {
				t.Fatal(f.events)
			}
		})
	}
}

func TestDNSMonitorUnsafeOrUnrelated(t *testing.T) {
	for _, reason := range []string{"sing-box", "controller", "cleanup", "stop", "unowned"} {
		t.Run(reason, func(t *testing.T) {
			l, f := dnsIncident(t)
			var m coreMonitor
			defer m.discard()
			want := LifecycleStopped
			switch reason {
			case "sing-box":
				l.snap.Prepared.Engine = state.EngineSingBox
			case "controller":
				f.health.ControllerReady = false
			case "cleanup":
				f.deactivateErr = errors.New("busy")
				want = LifecycleCleanupFailed
			case "stop":
				f.stopErr = errors.New("busy")
				want = LifecycleFailed
			case "unowned":
				l.snap.Prepared.RuntimeConfigPath = ""
				want = LifecycleFailed
			}
			for range 4 {
				m.tick(t.Context(), l, time.Now())
			}
			if l.Snapshot().State != want || !m.next.IsZero() || reason == "cleanup" && slices.Contains(f.events, "core-stop") {
				t.Fatal(l.Snapshot().State, f.events)
			}
		})
	}
}

type silentDNSCore struct{ *lifecycleFake }

func (f silentDNSCore) Health(ctx context.Context) (engine.HealthStatus, error) {
	h, _ := f.lifecycleFake.Health(ctx)
	return h, errors.Join(context.DeadlineExceeded, errors.New("private-probe-detail"))
}

func TestDNSMonitorDiagnostics(t *testing.T) {
	l, f := dnsIncident(t)
	var logs bytes.Buffer
	l.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	l.Core = silentDNSCore{f}
	var m coreMonitor
	triggerDNSFailure(t, l, &m)
	m.tick(t.Context(), l, m.next)
	if strings.Contains(logs.String(), "private-probe-detail") || strings.Count(logs.String(), "timeout=true") != 3 || !strings.Contains(logs.String(), "controllerReady=true") || !strings.Contains(logs.String(), "dnsReady=false") {
		t.Fatal("missing or unsafe diagnostics")
	}
}

func TestDNSMonitorPostActivationRollback(t *testing.T) {
	l, f := dnsIncident(t)
	var m coreMonitor
	triggerDNSFailure(t, l, &m)
	f.health.DNSReady = true
	f.healthAfterActivate = &engine.HealthStatus{Running: true, ControllerReady: true}
	m.tick(t.Context(), l, m.next)
	if l.Snapshot().State != LifecycleRecovering || !slices.Equal(f.events[2:], []string{"core-start", "gateway-activate", "gateway-deactivate", "core-stop"}) {
		t.Fatal(f.events)
	}
}

func TestDNSMonitorStopDuringReadiness(t *testing.T) {
	l, f := dnsIncident(t)
	var m coreMonitor
	triggerDNSFailure(t, l, &m)
	l.ReadyTimeout = time.Minute
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); m.tick(ctx, l, m.next) }()
	for l.Snapshot().Prepared.RuntimeConfigPath == "" {
		select {
		case <-ctx.Done():
			<-done
			t.Fatal("retry did not start")
		case <-time.After(time.Millisecond):
		}
	}
	err := l.Stop(ctx)
	<-done
	if err != nil || l.Snapshot().State != LifecycleStopped || slices.Contains(f.events, "gateway-activate") || !m.next.IsZero() {
		t.Fatal(err, f.events)
	}
}

func TestDNSMonitorBudgetResetsAfterStableReadiness(t *testing.T) {
	l, f := dnsIncident(t)
	m := coreMonitor{attempts: 3}
	f.health.DNSReady = true
	now := time.Now()
	m.tick(t.Context(), l, now)
	m.tick(t.Context(), l, now.Add(4*time.Minute))
	if m.attempts != 3 {
		t.Fatal("early reset")
	}
	m.tick(t.Context(), l, now.Add(5*time.Minute))
	if m.attempts != 0 {
		t.Fatal("budget not reset")
	}
}

func TestDNSMonitorOpenWrtTransaction(t *testing.T) {
	l, f := dnsIncident(t)
	a := testActivation(t, fakeGatewayController{events: &f.events}, fakeDNSController{events: &f.events})
	allowSyntheticGuard(t, a)
	l.Activation = a
	p := &l.snap.Prepared
	p.Capture.LoopMark = 2
	p.Capture.DNS = engine.DNSEndpoint{Enabled: true, Host: "0.0.0.0", Port: 7874}
	p.Controller = completePrepared(p.Capture).Controller
	if err := a.PrepareCapture(t.Context(), *p); err != nil {
		t.Fatal(err)
	}
	if err := a.Activate(t.Context(), *p); err != nil {
		t.Fatal(err)
	}
	if err := a.CommitCapture(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.events = nil
	var m coreMonitor
	triggerDNSFailure(t, l, &m)
	if err := a.State.SaveSettings(settingsRelativePath, map[string]string{"OPERATING_MODE": "server"}); err != nil {
		t.Fatal(err)
	}
	f.health.DNSReady = true
	m.tick(t.Context(), l, m.next)
	want := []string{"dns-restore", "gateway-cleanup", "core-stop", "core-start", "dns-backup", "gateway-apply", "dns-apply"}
	if !slices.Equal(f.events, want) || l.Snapshot().State != LifecycleRunning {
		t.Fatal(f.events, l.Snapshot().State)
	}
}
