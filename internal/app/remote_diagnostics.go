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
	gateway *OpenWrtActivation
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
	err := d.gateway.inspectGateway(ctx, func(active activeGatewayState, plan openwrt.GatewayPlan) error {
		report.CoreReady = preparedCoreReady(ctx, engine.PreparedCore{Engine: active.Engine, Controller: active.Controller, Capture: active.Capture}) == nil
		result, err := d.gateway.gateway.Check(ctx, plan)
		if err != nil {
			return err
		}
		report.Exists, report.Owned, report.PlanMatches = result.Exists, result.Owned, result.PlanMatches
		report.PolicyMatches, report.FirewallMatches = result.PolicyMatches, result.FirewallMatches
		report.OK = report.CoreReady && result.Exists && result.Owned && result.PlanMatches && result.PolicyMatches && result.FirewallMatches
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return report, &web.PublicError{Status: http.StatusConflict, Code: "gateway_inactive", Message: "No active gateway generation"}
	}
	if err != nil {
		return report, web.ErrUnavailable
	}
	return report, nil
}
