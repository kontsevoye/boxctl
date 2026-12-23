package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
	"github.com/kontsevoye/boxctl/internal/web"
)

type panelRestartKey struct{}

func panelRestart(ctx context.Context, reason string) context.Context {
	return context.WithValue(ctx, panelRestartKey{}, reason)
}

// RestartTrafficGuard belongs to a user-requested restart transaction, never
// to generic core availability or capture activation/deactivation.
type RestartTrafficGuard interface {
	Enabled() (bool, error)
	Begin(context.Context, engine.PreparedCore, string) (bool, error)
	Verify(context.Context, engine.PreparedCore) error
	Release(context.Context, engine.PreparedCore, func() error) error
	Remove(context.Context) error
	Status() web.RestartGuardStatus
}

func (guard *openWrtRestartGuard) Enabled() (bool, error) {
	settings, err := LoadRuntimeSettings(guard.activation.State)
	return settings.CoreRestartGuard, err
}

type openWrtRestartGuard struct {
	activation *OpenWrtActivation
	runner     openwrt.Runner
	mu         sync.Mutex
	status     web.RestartGuardStatus
}

func (guard *openWrtRestartGuard) Status() web.RestartGuardStatus {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	status := guard.status
	status.ProtectedInterfaces = append([]string(nil), status.ProtectedInterfaces...)
	status.TrustedInterfaces = append([]string(nil), status.TrustedInterfaces...)
	return status
}

func (guard *openWrtRestartGuard) recover(ctx context.Context) error {
	var plan *openwrt.RestartGuardPlan
	err := guard.activation.withTransaction(ctx, false, func() error {
		var err error
		plan, err = openwrt.RecoverRestartGuard(ctx, guard.runner)
		return err
	})
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if err != nil {
		guard.status.LastError = "Could not inspect restart protection; see system logs"
	} else if plan != nil {
		guard.status = web.RestartGuardStatus{Active: true, Reason: "recovery", ProtectedInterfaces: plan.Protected, TrustedInterfaces: plan.Trusted}
	} else {
		guard.status = web.RestartGuardStatus{}
	}
	return err
}

func previousIngress(plan openwrt.GatewayPlan) []string {
	names := plan.IncludeInterfaces
	if len(names) == 0 {
		names = plan.GuardLANInterfaces
	}
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return slices.Contains(plan.ExcludeInterfaces, name) })
}

func (guard *openWrtRestartGuard) plan(ctx context.Context, settings RuntimeSettings, previous ...string) (openwrt.RestartGuardPlan, error) {
	discovered, err := guard.activation.gateway.Detect(ctx)
	if err != nil {
		return openwrt.RestartGuardPlan{}, err
	}
	protected := append([]string(nil), discovered.LANInterfaces...)
	if settings.InterfaceMode == "explicit" {
		if len(settings.Included) != 0 || !settings.AutoDetectLAN {
			protected = slices.Clone(settings.Included)
		}
	} else {
		protected = slices.DeleteFunc(protected, func(name string) bool { return slices.Contains(settings.Excluded, name) })
	}
	// Historical ingress never grants an egress exception. A stale LAN
	// name may now refer to an uplink.
	trusted := normalizeStringList(append(slices.Clone(discovered.LANInterfaces), protected...))
	trusted = slices.DeleteFunc(trusted, func(name string) bool { return slices.Contains(discovered.WANInterfaces, name) })
	protected = append(protected, previous...)
	for _, name := range protected {
		if slices.Contains(discovered.WANInterfaces, name) {
			return openwrt.RestartGuardPlan{}, errors.New("restart guard cannot protect a WAN interface as LAN")
		}
	}

	plan := openwrt.RestartGuardPlan{Protected: normalizeStringList(protected), Trusted: trusted}
	_, err = openwrt.RenderRestartGuard(plan)
	return plan, err
}

func (guard *openWrtRestartGuard) validate(ctx context.Context, settings RuntimeSettings) error {
	if settings.OperatingMode != "gateway" {
		return errors.New("restart guard requires gateway mode")
	}
	if err := openwrt.CheckRestartGuardSupport(ctx, guard.runner); err != nil {
		return err
	}
	_, err := guard.plan(ctx, settings)
	return err
}

// Configure validates a saved policy without installing a blocking rule.
// The caller holds the lifecycle gate until the setting is persisted.
func (guard *openWrtRestartGuard) Configure(ctx context.Context, settings RuntimeSettings) error {
	if settings.CoreRestartGuard {
		if err := guard.validate(ctx, settings); err != nil {
			return errors.Join(err, &web.PublicError{Status: http.StatusConflict, Code: "restart_guard_unavailable", Message: "Restart protection requires gateway mode, identifiable LAN interfaces, and disabled software and hardware flow offloading"})
		}
		return nil
	}
	return guard.Remove(ctx)
}

func (guard *openWrtRestartGuard) Begin(ctx context.Context, _ engine.PreparedCore, reason string) (bool, error) {
	settings, err := LoadRuntimeSettings(guard.activation.State)
	if err != nil || !settings.CoreRestartGuard {
		return false, err
	}
	if err := guard.validate(ctx, settings); err != nil {
		return false, err
	}
	var plan openwrt.RestartGuardPlan
	err = guard.activation.withTransaction(ctx, false, func() error {
		active, err := guard.activation.loadActiveGatewayState()
		if err != nil {
			return err
		}
		check, err := guard.activation.gateway.Check(ctx, active.Plan)
		if err != nil {
			return err
		}
		if !check.Exists || !check.Owned || !check.PlanMatches || !check.PolicyMatches || !check.FirewallMatches {
			return errors.New("cannot protect restart: active gateway ownership is not healthy")
		}
		previous := previousIngress(active.Plan)
		installed, err := openwrt.RecoverRestartGuard(ctx, guard.runner)
		if err != nil {
			return err
		}
		if installed != nil {
			previous = append(previous, installed.Protected...)
		}
		plan, err = guard.plan(ctx, settings, previous...)
		if err != nil {
			return err
		}
		return openwrt.ApplyRestartGuard(ctx, guard.runner, plan)
	})
	if err != nil {
		// The commit may have succeeded even if readback failed.
		recovery, cancel := context.WithTimeout(context.Background(), openWrtRollbackTimeout)
		defer cancel()
		return false, errors.Join(err, guard.recover(recovery))
	}
	guard.mu.Lock()
	guard.status = web.RestartGuardStatus{Active: true, Reason: reason, ProtectedInterfaces: plan.Protected, TrustedInterfaces: plan.Trusted}
	guard.mu.Unlock()
	return true, nil
}

func (guard *openWrtRestartGuard) Verify(ctx context.Context, prepared engine.PreparedCore) error {
	return guard.activation.withTransaction(ctx, false, func() error { return guard.verifyLocked(ctx, prepared) })
}

func (guard *openWrtRestartGuard) verifyLocked(ctx context.Context, prepared engine.PreparedCore) error {
	active, err := guard.activation.loadActiveGatewayState()
	if err != nil {
		return err
	}
	if active.Engine != prepared.Engine || active.Controller != prepared.Controller {
		return errors.New("active gateway belongs to another core")
	}
	check, err := guard.activation.gateway.Check(ctx, active.Plan)
	if err != nil {
		return err
	}
	if !check.Exists || !check.Owned || !check.PlanMatches || !check.PolicyMatches || !check.FirewallMatches {
		return errors.New("replacement gateway state did not pass verification")
	}
	backup, err := guard.activation.loadDNSBackup()
	if err != nil {
		return err
	}
	return openwrt.NewDNSManager(guard.runner).Check(ctx, active.Plan, backup)
}

// Keep fw update/stop out of the final verification and removal window.
func (guard *openWrtRestartGuard) Release(ctx context.Context, prepared engine.PreparedCore, ready func() error) error {
	err := guard.activation.withTransaction(ctx, false, func() error {
		if err := guard.verifyLocked(ctx, prepared); err != nil {
			return err
		}
		if err := ready(); err != nil {
			return err
		}
		return openwrt.RemoveRestartGuard(ctx, guard.runner)
	})
	return guard.recordRemoval(err)
}

func (guard *openWrtRestartGuard) Remove(ctx context.Context) error {
	err := guard.activation.withTransaction(ctx, false, func() error { return openwrt.RemoveRestartGuard(ctx, guard.runner) })
	return guard.recordRemoval(err)
}

func (guard *openWrtRestartGuard) recordRemoval(err error) error {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if err == nil {
		guard.status = web.RestartGuardStatus{}
	} else {
		guard.status.LastError = "Restart guard cleanup could not be verified; see system logs"
	}
	return err
}

func (lifecycle *Lifecycle) beginRestartGuard(ctx context.Context, current engine.PreparedCore) (context.Context, func() error, error) {
	reason, _ := ctx.Value(panelRestartKey{}).(string)
	noop := func() error { return nil }
	if reason == "" || lifecycle.RestartGuard == nil {
		return ctx, noop, nil
	}
	active, err := lifecycle.RestartGuard.Begin(ctx, current, reason)
	if err != nil || !active {
		return ctx, noop, err
	}
	lifecycle.guardInProgress = true
	// Bound the operation even when the browser disconnects. Protection
	// itself has no deadline.
	operation, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	return operation, func() error {
		defer cancel()
		defer func() { lifecycle.guardInProgress = false }()
		// A failed replacement AND rollback must not reopen forwarding.
		// Leave the guard in place for a subsequent Start.
		if lifecycle.Snapshot().State != LifecycleRunning {
			return errors.New("restart guard retained until verified recovery or explicit release")
		}
		cleanup, cancelCleanup := context.WithTimeout(context.Background(), openWrtRollbackTimeout)
		defer cancelCleanup()
		if err := lifecycle.releaseRestartGuard(cleanup); err != nil {
			return fmt.Errorf("remove restart guard: %w", err)
		}
		return nil
	}, nil
}

func (lifecycle *Lifecycle) restartGuardPending() bool {
	if lifecycle.RestartGuard == nil {
		return false
	}
	status := lifecycle.RestartGuard.Status()
	return status.Active || status.LastError != ""
}

func (lifecycle *Lifecycle) releaseRestartGuard(ctx context.Context) error {
	snapshot := lifecycle.Snapshot()
	return lifecycle.RestartGuard.Release(ctx, snapshot.Prepared, func() error {
		health, err := lifecycle.Core.Health(ctx)
		if err != nil {
			return err
		}
		if !health.Running || !health.ControllerReady || (snapshot.Prepared.Capture.DNS.Enabled && !health.DNSReady) {
			return errors.New("core is not ready to release restart protection")
		}
		return ctx.Err()
	})
}

// retryRestartGuardCleanup runs only between lifecycle operations. It cannot
// remove another transaction's guard or interfere with a rollback.
func (lifecycle *Lifecycle) retryRestartGuardCleanup() {
	if lifecycle.RestartGuard == nil || !lifecycle.opMu.TryLock() {
		return
	}
	defer lifecycle.opMu.Unlock()
	if lifecycle.Snapshot().State != LifecycleRunning || !lifecycle.restartGuardPending() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), openWrtRollbackTimeout)
	defer cancel()
	if err := lifecycle.releaseRestartGuard(ctx); err != nil {
		lifecycle.Logger.Warn("retry restart guard cleanup", "error", err)
	}
}
