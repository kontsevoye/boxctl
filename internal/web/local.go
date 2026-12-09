package web

import (
	"context"
	"errors"
	"net/http"
)

// LocalPanelContext marks connections accepted on the private Unix listener.
// The browser origin is used only for links presented to the local operator.
func LocalPanelContext(ctx context.Context, browserOrigin string) context.Context {
	return context.WithValue(ctx, contextLocalPanel, browserOrigin)
}

func localPanelOrigin(ctx context.Context) string {
	origin, _ := ctx.Value(contextLocalPanel).(string)
	return origin
}

func (s *Server) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	if !s.trustedLoginOrigin(r) {
		writeAPIError(w, r, http.StatusForbidden, "origin_rejected", "Cross-site login requests are not allowed")
		return
	}
	if !s.acquireMutation(r.Context()) {
		writeAPIError(w, r, http.StatusServiceUnavailable, "request_canceled", "Login request was canceled")
		return
	}
	defer s.releaseMutation()

	result := struct {
		BrowserOrigin string `json:"browserOrigin"`
		SetupRequired bool   `json:"setupRequired"`
		Authenticated bool   `json:"authenticated"`
		CSRFToken     string `json:"csrfToken,omitempty"`
	}{BrowserOrigin: localPanelOrigin(r.Context())}
	credential, err := s.services.Credentials.Credential(r.Context())
	if errors.Is(err, ErrNotFound) {
		result.SetupRequired = true
		writeData(w, http.StatusOK, result)
		return
	}
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	if credential.UserID == "" {
		credential.UserID = "administrator"
	}
	token, claims, err := s.sessions.issue(r.Context(), credential)
	if err != nil {
		writeAPIError(w, r, http.StatusInternalServerError, "authentication_unavailable", "Authentication is unavailable")
		return
	}
	s.setSessionCookie(w, r, token)
	result.Authenticated, result.CSRFToken = true, claims.CSRF
	writeData(w, http.StatusOK, result)
}
