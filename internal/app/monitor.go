package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/state"
)

// Only the monitor owns the spare runtime. Each attempt transfers a separate
// clone to the supervisor, which may delete it even on a failed start.
type coreMonitor struct {
	generation   string
	started      time.Time
	failures     int
	healthySince time.Time
	attempts     int
	next         time.Time
	spare        engine.PreparedCore
	gateway      *rollbackGateway
}

var dnsRetryDelays = [...]time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute}

func (m *coreMonitor) discard() {
	engine.CleanupPreparedRuntime(m.spare)
	m.spare = engine.PreparedCore{}
	m.gateway = nil
	m.next = time.Time{}
}

func (l *Lifecycle) Monitor(ctx context.Context) {
	if l.lockOperation(ctx) != nil {
		return
	}
	l.defaults()
	l.opMu.Unlock()
	ticker := time.NewTicker(l.MonitorInterval)
	defer ticker.Stop()
	var m coreMonitor
	defer m.discard()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.retryRestartGuardCleanup()
			m.tick(ctx, l, time.Now())
		}
	}
}

// Never count time waiting behind another lifecycle operation as probe time.
// The operation gate is released throughout backoff.
func (m *coreMonitor) tick(ctx context.Context, l *Lifecycle, now time.Time) {
	if !l.opMu.TryLock() {
		return
	}
	defer l.opMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	s := l.Snapshot()
	if s.State == LifecycleRecovering {
		if !m.next.IsZero() && !now.Before(m.next) {
			m.retry(ctx, l)
		}
		return
	}
	if !m.next.IsZero() {
		m.discard()
	}
	if s.State != LifecycleRunning {
		m.failures = 0
		if s.State == LifecycleCleanupFailed {
			l.Logger.Warn("retrying unresolved owned activation cleanup")
			_ = l.stopLocked(context.Background())
		}
		return
	}
	if !s.StartedAt.Equal(m.started) || s.Prepared.RuntimeConfigPath != m.generation {
		m.failures = 0
		m.healthySince = time.Time{}
		m.started, m.generation = s.StartedAt, s.Prepared.RuntimeConfigPath
	}
	probe, cancel := context.WithTimeout(ctx, l.MonitorInterval)
	begin := time.Now()
	h, err := l.Core.Health(probe)
	elapsed := time.Since(begin)
	cancel()
	if ctx.Err() != nil {
		return
	}
	l.recordHealth(h, err)
	dnsFailed := s.Prepared.Capture.DNS.Enabled && !h.DNSReady
	if h.Running && err == nil && h.ControllerReady && !dnsFailed {
		m.failures = 0
		if m.healthySince.IsZero() {
			m.healthySince = now
		}
		if now.Sub(m.healthySince) >= 5*time.Minute {
			m.attempts = 0
		}
		return
	}
	m.healthySince = time.Time{}
	m.failures++
	var networkError net.Error
	timeout := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &networkError) && networkError.Timeout())
	l.Logger.Warn("core readiness probe failed",
		"engine", s.Prepared.Engine, "pid", h.PID, "running", h.Running,
		"controllerReady", h.ControllerReady, "dnsEnabled", s.Prepared.Capture.DNS.Enabled, "dnsReady", h.DNSReady,
		"elapsed", elapsed, "dnsElapsed", h.DNSProbeDuration, "timeout", timeout, "failures", m.failures)
	if h.Running && m.failures < l.ControllerFailures {
		return
	}
	l.Logger.Error("core unavailable; restoring DNS and removing capture", "failures", m.failures)
	m.failures = 0
	// A crash, controller outage or another engine retains explicit recovery.
	if !h.Running || !h.ControllerReady || !dnsFailed || s.Prepared.Engine != state.EngineMihomo {
		_ = l.stopLocked(context.Background())
		return
	}
	m.beginRecovery(ctx, l, s)
}

func (m *coreMonitor) beginRecovery(ctx context.Context, l *Lifecycle, s LifecycleSnapshot) {
	if m.attempts < len(dnsRetryDelays) {
		var err error
		snapshot, cancel := context.WithTimeout(ctx, l.MonitorInterval)
		m.gateway, err = l.snapshotRollbackGateway(snapshot)
		cancel()
		if err == nil {
			m.spare, err = engine.ClonePreparedRuntime(s.Prepared)
		}
		if err != nil {
			l.Logger.Warn("cannot snapshot active Mihomo generation for DNS recovery")
		}
	}
	if ctx.Err() != nil {
		m.discard()
		return
	}
	if l.stopLocked(context.Background()) != nil {
		m.discard()
		return
	}
	m.schedule(l)
}

func (m *coreMonitor) schedule(l *Lifecycle) {
	state := LifecycleFailed
	message := "Mihomo DNS readiness failed; automatic recovery exhausted"
	if m.attempts < len(dnsRetryDelays) {
		if m.spare.RuntimeConfigPath == "" {
			message = "Mihomo DNS readiness failed; could not preserve the active configuration"
		} else {
			delay := dnsRetryDelays[m.attempts]
			m.next = time.Now().Add(delay)
			state = LifecycleRecovering
			message = fmt.Sprintf("Mihomo DNS readiness failed; recovery attempt %d/%d scheduled after %s", m.attempts+1, len(dnsRetryDelays), delay)
		}
	}
	m.publish(l, state, message)
}

func (m *coreMonitor) publish(l *Lifecycle, state LifecycleState, message string) {
	if state == LifecycleFailed {
		m.discard()
		l.Logger.Error(message)
	} else {
		l.Logger.Warn(message)
	}
	l.mu.Lock()
	l.snap = LifecycleSnapshot{State: state, LastError: message, recoveryMessage: message, LastChecked: time.Now().UTC()}
	l.mu.Unlock()
}

func (m *coreMonitor) retry(ctx context.Context, l *Lifecycle) {
	if l.RestartGuard != nil {
		guard := l.RestartGuard.Status()
		if guard.Active || guard.LastError != "" {
			m.publish(l, LifecycleFailed, "Mihomo DNS recovery blocked by unresolved restart guard")
			return
		}
	}
	m.attempts++
	l.Logger.Info("attempting Mihomo DNS recovery", "attempt", m.attempts)
	attempt, cancel := context.WithTimeout(ctx, 2*time.Minute)
	l.mu.Lock()
	l.cancelRecovery = cancel
	l.mu.Unlock()
	defer func() {
		cancel()
		l.mu.Lock()
		l.cancelRecovery = nil
		l.mu.Unlock()
	}()
	target, err := engine.ClonePreparedRuntime(m.spare)
	if err == nil {
		var accepted bool
		accepted, err = l.restorePreparedAfterFailure(attempt, target, m.gateway)
		if !accepted && l.Snapshot().State != LifecycleCleanupFailed {
			engine.CleanupPreparedRuntime(target)
		}
	}
	if err == nil {
		m.discard()
		l.Logger.Info("Mihomo DNS recovery succeeded", "attempt", m.attempts)
		return
	}
	s := l.Snapshot()
	cancelled := errors.Is(attempt.Err(), context.Canceled)
	l.Logger.Warn("Mihomo DNS recovery attempt failed", "attempt", m.attempts, "state", s.State, "cancelled", cancelled)
	if cancelled || s.State == LifecycleCleanupFailed || lifecycleOwnsPreparedCore(s.Prepared) {
		m.discard()
		return
	}
	m.schedule(l)
}
