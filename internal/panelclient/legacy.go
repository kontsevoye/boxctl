package panelclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

func unavailable(err error, allowNotFound bool) bool {
	var e *HTTPError
	return errors.As(err, &e) && (e.Status == http.StatusNotImplemented || allowNotFound && e.Status == http.StatusNotFound)
}

type legacyCapabilities struct {
	CoreName    string          `json:"coreName"`
	CoreVersion string          `json:"coreVersion"`
	Features    map[string]bool `json:"features"`
}

func (c *Client) capabilities(ctx context.Context) (legacyCapabilities, error) {
	var caps legacyCapabilities
	data, err := c.call(ctx, "GET", "/core/capabilities", Input{}, nil)
	if err == nil {
		err = json.Unmarshal(data, &caps)
	}
	return caps, err
}

func (c *Client) engineList(ctx context.Context) (json.RawMessage, error) {
	data, err := c.call(ctx, "GET", "/engines", Input{}, nil)
	if err == nil {
		var list []json.RawMessage
		if e := json.Unmarshal(data, &list); e != nil {
			return nil, e
		}
		if len(list) > 0 {
			return data, nil
		}
	} else if !unavailable(err, true) {
		return nil, err
	}
	caps, err := c.capabilities(ctx)
	if err != nil {
		return nil, err
	}
	installed := caps.CoreName != "unavailable"
	id := caps.CoreName
	if !installed {
		id = "mihomo"
	}
	name, format, extensions := "Mihomo", "yaml", []string{".yaml", ".yml"}
	switch id {
	case "mihomo":
	case "sing-box":
		name, format, extensions = "sing-box", "json", []string{".json"}
	default:
		return nil, errors.New("panel did not identify its legacy engine")
	}
	mihomo := id == "mihomo"
	engine := map[string]any{"id": id, "displayName": name, "configFormat": format, "extensions": extensions, "installed": installed, "compatible": true, "selected": true, "running": installed, "supportedCaptureModes": []string{},
		"management": map[string]bool{"remoteProfiles": mihomo, "proxySubscriptions": mihomo, "localRuleLists": mihomo, "fakeIPCapture": mihomo, "updates": mihomo, "externalDashboard": mihomo && caps.Features["externalDashboard"]}}
	if caps.CoreVersion != "" {
		engine["version"] = caps.CoreVersion
	}
	return json.Marshal([]any{engine})
}

func (c *Client) engineUpdate(ctx context.Context, a Action, path string, in Input) (json.RawMessage, error) {
	if in.Params["engine"] != "mihomo" {
		return c.call(ctx, a.Method, path, in, nil)
	}
	// Discover the route with a read before sending an install. A POST with an
	// ambiguous result (including 404) must never be replayed on another route.
	data, err := c.call(ctx, "GET", path, Input{}, nil)
	if err == nil {
		if a.Method == "GET" {
			return data, nil
		}
		data, err = c.call(ctx, "POST", path, in, nil)
		if !unavailable(err, false) {
			return data, err
		}
	} else if !unavailable(err, true) {
		return nil, err
	}
	caps, capsErr := c.capabilities(ctx)
	if capsErr != nil {
		return nil, capsErr
	}
	if caps.CoreName != "mihomo" {
		return nil, err
	}
	// A missing scoped update on a multi-engine server need not indicate a
	// single-engine legacy manager. Require absent catalog for a 404 fallback.
	var apiErr *HTTPError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
		_, catalogErr := c.call(ctx, "GET", "/engines", Input{}, nil)
		if catalogErr == nil {
			return nil, err
		}
		if !unavailable(catalogErr, true) {
			return nil, catalogErr
		}
	}
	return c.call(ctx, a.Method, "/core/update", in, nil)
}

type profileIdentity struct {
	ID, Engine string
	Active     bool
}

func (c *Client) verifyActiveMihomo(ctx context.Context, profilePath, id string) error {
	data, err := c.call(ctx, "GET", profilePath, Input{}, nil)
	if err != nil {
		return err
	}
	var p profileIdentity
	if err = json.Unmarshal(data, &p); err != nil {
		return err
	}
	if !p.Active || p.Engine != "mihomo" || p.ID != id {
		return &HTTPError{409, "profile_scope", "The legacy config endpoint requires the exact active Mihomo profile ID"}
	}
	return nil
}

// Older managers expose only an active-config endpoint. Read the profile's
// identity on either side of the global read. Writes must stay scoped because
// a revision can be shared by two profiles and the active target can switch.
func (c *Client) profileDocument(ctx context.Context, path, id string) (json.RawMessage, bool, error) {
	data, err := c.call(ctx, "GET", path, Input{}, nil)
	if !unavailable(err, true) {
		return data, false, err
	}
	profilePath := strings.TrimSuffix(path, "/config")
	if err = c.verifyActiveMihomo(ctx, profilePath, id); err != nil {
		return nil, false, err
	}
	data, err = c.call(ctx, "GET", "/config", Input{}, nil)
	if err != nil {
		return nil, false, err
	}
	var d struct {
		Format, Engine string
		Profile        *profileIdentity
	}
	if err = json.Unmarshal(data, &d); err != nil {
		return nil, false, err
	}
	if d.Format != "yaml" || (d.Engine != "" && d.Engine != "mihomo") || (d.Profile != nil && (d.Profile.ID != id || d.Profile.Engine != "mihomo")) {
		return nil, false, errors.New("legacy config does not match the requested active Mihomo profile")
	}
	if err = c.verifyActiveMihomo(ctx, profilePath, id); err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func legacyWriteError() error {
	return &HTTPError{501, "profile_write_unsupported", "This manager cannot bind an active-config write to the requested profile. Use config.save to target the active configuration explicitly."}
}
