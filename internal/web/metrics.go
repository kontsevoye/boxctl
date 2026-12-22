package web

import "net/http"

// MetricsSettings never contains a credential. The generated token is returned
// once, only in the response to the authenticated mutation that issued it.
type MetricsSettings struct {
	Revision      uint64 `json:"revision"`
	Enabled       bool   `json:"enabled"`
	AllowedCIDRs  string `json:"allowedCIDRs"`
	Mode          string `json:"mode"`
	URL           string `json:"url"`
	Interval      int    `json:"intervalSeconds"`
	Timeout       int    `json:"timeoutSeconds"`
	ProxyDetails  bool   `json:"proxyDetails"`
	Clients       bool   `json:"clients"`
	Domains       string `json:"domains"`
	ClientDomains bool   `json:"clientDomains"`
	Limit         int    `json:"labelLimit"`
}

type MetricsUpdate struct {
	MetricsSettings
	Rotate bool `json:"rotateToken"`
}

type MetricsResponse struct {
	MetricsSettings
	Token string `json:"token,omitempty"`
}

type MetricsService interface {
	http.Handler
	Settings() MetricsSettings
	Update(MetricsUpdate) (MetricsResponse, error)
}

func (s *Server) handleMetricsSettings(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	m := s.services.Metrics
	if m == nil {
		writeUnsupported(w, r)
		return
	}
	if r.Method == http.MethodGet {
		writeData(w, http.StatusOK, m.Settings())
		return
	}
	var update MetricsUpdate
	if !s.decodeJSON(w, r, &update) {
		return
	}
	result, err := m.Update(update)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeData(w, http.StatusOK, result)
}
