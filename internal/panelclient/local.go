package panelclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kontsevoye/boxctl/internal/localpanel"
)

// OpenLocal uses the manager socket as the OS-level authentication boundary.
// The second result reports whether the panel still needs administrator setup.
func OpenLocal(ctx context.Context, stateDir string) (*Client, bool, error) {
	socket := localpanel.SocketPath(stateDir)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return localpanel.Dial(ctx, socket)
		},
		IdleConnTimeout: 60 * time.Second,
	}
	c := newClient(localpanel.Origin, transport)
	c.local = true
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := c.call(ctx, http.MethodPost, "/auth/local", Input{}, nil)
	if err != nil {
		return nil, false, fmt.Errorf("local panel at %s unavailable (check that the boxctl manager is running and accessible): %w", socket, err)
	}
	var result struct {
		BrowserOrigin string
		SetupRequired bool
		Authenticated bool
		CSRFToken     string
	}
	if json.Unmarshal(raw, &result) != nil {
		return nil, false, errors.New("invalid local panel session response")
	}
	origin, err := url.Parse(result.BrowserOrigin)
	if err != nil || origin.Hostname() == "" || origin.User != nil ||
		(origin.Scheme != "http" && origin.Scheme != "https") || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || strings.Trim(origin.EscapedPath(), "/") != "" {
		return nil, false, errors.New("invalid local panel browser origin")
	}
	c.browserOrigin = origin.Scheme + "://" + origin.Host
	if result.SetupRequired {
		return c, true, nil
	}
	if !result.Authenticated || result.CSRFToken == "" {
		return nil, false, errors.New("local panel did not issue an authenticated session")
	}
	c.csrf = result.CSRFToken
	return c, false, nil
}
