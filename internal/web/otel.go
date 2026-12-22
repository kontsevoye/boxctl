package web

import "net/http"

type LogExportSettings struct {
	Revision    uint64 `json:"revision"`
	Enabled     bool   `json:"enabled"`
	Endpoint    string `json:"endpoint"`
	MinLevel    string `json:"minLevel"`
	IncludeCore bool   `json:"includeCore"`
}

type LogExportUpdate struct {
	LogExportSettings
	Token      string `json:"token,omitempty"`
	ClearToken bool   `json:"clearToken,omitempty"`
}

type LogExportStatus struct {
	LogExportSettings
	HasToken  bool   `json:"hasToken"`
	Sent      uint64 `json:"sent"`
	Dropped   uint64 `json:"dropped"`
	LastError string `json:"lastError,omitempty"`
}

type LogExportService interface {
	Settings() LogExportStatus
	Update(LogExportUpdate) (LogExportStatus, error)
}

func (s *Server) handleLogExport(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet, http.MethodPut) {
		return
	}
	m := s.services.LogExport
	if m == nil {
		writeUnsupported(w, r)
		return
	}
	if r.Method == http.MethodGet {
		writeData(w, http.StatusOK, m.Settings())
		return
	}
	var u LogExportUpdate
	if !s.decodeJSON(w, r, &u) {
		return
	}
	result, err := m.Update(u)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	writeData(w, http.StatusOK, result)
}
