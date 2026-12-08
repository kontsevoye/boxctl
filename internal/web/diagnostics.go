package web

import (
	"context"
	"net/http"
	"time"
)

// DiagnosticCheck exposes the check identity and outcome. Local command errors
// may quote native configuration or process output and stay on the router.
type DiagnosticCheck struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
}

type DoctorDiagnostics struct {
	OK             bool              `json:"ok"`
	Version        string            `json:"version"`
	SelectedEngine string            `json:"selectedEngine,omitempty"`
	CheckedAt      time.Time         `json:"checkedAt"`
	Checks         []DiagnosticCheck `json:"checks"`
}

type FirewallDiagnostics struct {
	OK              bool `json:"ok"`
	CoreReady       bool `json:"coreReady"`
	Exists          bool `json:"exists"`
	Owned           bool `json:"owned"`
	PlanMatches     bool `json:"planMatches"`
	PolicyMatches   bool `json:"policyMatches"`
	FirewallMatches bool `json:"firewallMatches"`
}

type DiagnosticService interface {
	Doctor(context.Context) DoctorDiagnostics
	Firewall(context.Context) (FirewallDiagnostics, error)
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.services.Diagnostics == nil {
		writeUnsupported(w, r)
		return
	}
	writeData(w, http.StatusOK, s.services.Diagnostics.Doctor(r.Context()))
}

func (s *Server) handleFirewallDiagnostics(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.services.Diagnostics == nil {
		writeUnsupported(w, r)
		return
	}
	report, err := s.services.Diagnostics.Firewall(r.Context())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeData(w, http.StatusOK, report)
}
