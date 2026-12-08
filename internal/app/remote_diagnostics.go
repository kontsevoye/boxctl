package app

import (
	"context"
	"errors"
	"io/fs"
	"net/http"

	"github.com/kontsevoye/boxctl/internal/engine"
	"github.com/kontsevoye/boxctl/internal/platform/openwrt"
	"github.com/kontsevoye/boxctl/internal/web"
)

type remoteDiagnostics struct {
	root    string
	actions *Actions
	gateway interface {
		activeGenerationProvider
		Diagnose(context.Context, engine.PreparedCore) (openwrt.CheckResult, error)
	}
}

func (d *remoteDiagnostics) Doctor(ctx context.Context) web.DoctorDiagnostics {
	ctx, cancel := context.WithTimeout(ctx, oneShotOperationTimeout)
	defer cancel()
	local := d.actions.inspectDoctor(ctx, d.root)
	report := web.DoctorDiagnostics{OK: local.Healthy(), Version: local.Version, SelectedEngine: local.SelectedEngine, CheckedAt: local.CheckedAt}
	for _, check := range local.Checks {
		report.Checks = append(report.Checks, web.DiagnosticCheck{Name: check.Name, OK: check.OK})
	}
	return report
}

func (d *remoteDiagnostics) Firewall(ctx context.Context) (web.FirewallDiagnostics, error) {
	var report web.FirewallDiagnostics
	if d.gateway == nil {
		return report, &web.PublicError{Status: http.StatusNotImplemented, Code: "gateway_unavailable", Message: "Gateway diagnostics are unavailable in this mode"}
	}
	ctx, cancel := context.WithTimeout(ctx, oneShotOperationTimeout)
	defer cancel()
	active, err := d.gateway.ActivePrepared(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return report, &web.PublicError{Status: http.StatusConflict, Code: "gateway_inactive", Message: "No active gateway generation"}
	}
	if err != nil {
		return report, web.ErrUnavailable
	}
	report.CoreReady = preparedCoreReady(ctx, active) == nil
	result, err := d.gateway.Diagnose(ctx, active)
	if err != nil {
		return report, web.ErrUnavailable
	}
	report.Exists, report.Owned, report.PlanMatches = result.Exists, result.Owned, result.PlanMatches
	report.PolicyMatches, report.FirewallMatches = result.PolicyMatches, result.FirewallMatches
	report.OK = report.CoreReady && result.Exists && result.Owned && result.PlanMatches && result.PolicyMatches && result.FirewallMatches
	return report, nil
}
