package panelclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

func configuredPassword() (string, error) {
	path := os.Getenv("BOXCTL_PASSWORD_FILE")
	if path == "" {
		return "", errors.New("set BOXCTL_PASSWORD_FILE to the administrator password file")
	}
	raw, err := readInputFile(path, 8192, true)
	if err != nil {
		return "", fmt.Errorf("read password file: %w", err)
	}
	defer clear(raw)
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if password == "" {
		return "", errors.New("empty password file")
	}
	return password, nil
}

// A password-bearing request can be reflected by a proxy or a custom panel.
// Only known status codes and local messages can escape this boundary.
func credentialError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var remote *HTTPError
	if !errors.As(err, &remote) {
		return errors.New("credential request failed")
	}
	code := remote.Code
	switch code {
	case "csrf_failed", "origin_rejected", "invalid_password", "invalid_credentials", "rate_limited", "setup_complete",
		"setup_session_reset_failed", "invalid_json", "not_found", "unauthorized", "unsupported":
	default:
		code = "credential_request_failed"
	}
	return &HTTPError{Status: remote.Status, Code: code, Message: "Panel rejected credential request"}
}

func (c *Client) credentialAction(ctx context.Context, a Action, in Input) (json.RawMessage, error) {
	if len(in.Body) == 0 {
		if c.local {
			return nil, errors.New("enter the administrator password for this action")
		}
		origin, err := panelOrigin(os.Getenv("BOXCTL_URL"))
		if err != nil || c.origin != origin {
			return nil, errors.New("credential file belongs to the configured BOXCTL_URL")
		}
		pw, err := configuredPassword()
		if err != nil {
			return nil, err
		}
		payload := map[string]string{"password": pw}
		if a.ID == "passkeys.delete" {
			payload["id"] = in.Params["id"]
		}
		in.Body, _ = json.Marshal(payload)
		defer clear(in.Body)
	}
	data, err := c.call(ctx, a.Method, a.Path, in, nil)
	if err != nil {
		return nil, credentialError(err)
	}
	if a.ID == "setup.initialize" {
		var status struct{ Required *bool }
		if json.Unmarshal(data, &status) != nil || status.Required == nil || *status.Required {
			return nil, errors.New("panel did not confirm administrator setup")
		}
		return json.RawMessage(`{"required":false}`), nil
	}
	if string(data) != "null" {
		return nil, errors.New("unexpected passkey deletion response")
	}
	return json.RawMessage("null"), nil
}
