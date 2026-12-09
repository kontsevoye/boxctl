package panelclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const MaxBackup = 32 << 20

type Client struct {
	origin        string
	browserOrigin string
	local         bool
	http          *http.Client
	mu            sync.RWMutex
	csrf          string
}

// panelOrigin validates and canonicalizes the authority used for requests,
// browser links and binding a protected credential to its configured panel.
func panelOrigin(value string) (string, error) {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Trim(u.EscapedPath(), "/") != "" {
		return "", errors.New("BOXCTL_URL must be an HTTP(S) panel origin")
	}
	host := u.Hostname()
	loopbackHTTP := u.Scheme == "http" && (strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback())
	if u.Scheme != "https" && !loopbackHTTP {
		return "", errors.New("use HTTPS for a remote panel or HTTP over a loopback tunnel")
	}
	if !strings.Contains(host, ":") {
		host = strings.ToLower(host)
	}
	port := u.Port()
	defaultPort := "443"
	if u.Scheme == "http" {
		defaultPort = "80"
	}
	switch {
	case port != "" && port != defaultPort:
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return (&url.URL{Scheme: u.Scheme, Host: host}).String(), nil
}

// New accepts a TLS origin or a loopback HTTP endpoint (including an SSH tunnel).
func New(origin string) (*Client, error) {
	origin, err := panelOrigin(origin)
	if err != nil {
		return nil, err
	}
	var transport http.RoundTripper
	if certFile := os.Getenv("BOXCTL_CA_FILE"); certFile != "" {
		pem, err := os.ReadFile(certFile) // #nosec G304 G703 -- explicitly selected local CA bundle.
		if err != nil {
			return nil, fmt.Errorf("read BOXCTL_CA_FILE: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("BOXCTL_CA_FILE contains no certificates")
		}
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		transport = t
	}
	return newClient(origin, transport), nil
}

func newClient(origin string, transport http.RoundTripper) *Client {
	jar, _ := cookiejar.New(nil)
	return &Client{origin: origin, browserOrigin: origin, http: &http.Client{Transport: transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *Client) BrowserOrigin() string {
	if c.browserOrigin != "" {
		return c.browserOrigin
	}
	return c.origin
}

// FromEnv logs in with an existing administrator password. File contents never
// appear in argv, logs, errors or command output.
func FromEnv(ctx context.Context) (*Client, error) {
	c, err := New(os.Getenv("BOXCTL_URL"))
	if err != nil {
		return nil, err
	}
	password, err := configuredPassword()
	if err != nil {
		return nil, err
	}
	return c, c.Login(ctx, password)
}

func (c *Client) Login(ctx context.Context, password string) error {
	body, _ := json.Marshal(map[string]string{"password": password})
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := c.call(ctx, "POST", "/auth/login", Input{Body: body}, nil)
	if err != nil {
		return credentialError(err)
	}
	var session struct {
		CSRFToken     string `json:"csrfToken"`
		Authenticated bool   `json:"authenticated"`
	}
	if json.Unmarshal(raw, &session) != nil || session.CSRFToken == "" || !session.Authenticated {
		return errors.New("panel did not issue an authenticated session")
	}
	c.mu.Lock()
	c.csrf = session.CSRFToken
	c.mu.Unlock()
	return nil
}

// HTTPError carries the panel's safe public error, never the request body.
type HTTPError struct {
	Status        int
	Code, Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("panel HTTP %d (%s): %s", e.Status, e.Code, e.Message)
}

type InputError struct{ Message string }

func (e *InputError) Error() string            { return e.Message }
func invalid(format string, args ...any) error { return &InputError{fmt.Sprintf(format, args...)} }
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("data exceeds size limit")
	}
	return data, err
}

func (c *Client) request(ctx context.Context, method, path string, in Input, headers http.Header) (*http.Response, error) {
	data := []byte(in.Body)
	if in.Binary != nil {
		data = in.Binary
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+"/api/v1"+path, bytes.NewReader(data)) // #nosec G704 -- validated panel origin and catalog route.
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if method != "GET" {
		req.Header.Set("Origin", c.origin)
		c.mu.RLock()
		csrf := c.csrf
		c.mu.RUnlock()
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if len(data) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for k, v := range headers {
		req.Header[k] = v
	}
	res, err := c.http.Do(req) // #nosec G704 -- requests are confined to the configured origin; redirects are disabled.
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		return res, nil
	}
	defer res.Body.Close()
	var envelope struct {
		Error struct{ Code, Message string }
	}
	if b, err := readLimited(res.Body, 65536); err == nil {
		_ = json.Unmarshal(b, &envelope)
	}
	return nil, &HTTPError{res.StatusCode, envelope.Error.Code, envelope.Error.Message}
}

func (c *Client) call(ctx context.Context, method, path string, in Input, headers http.Header) (json.RawMessage, error) {
	res, err := c.request(ctx, method, path, in, headers)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == 204 {
		return json.RawMessage("null"), nil
	}
	b, err := readLimited(res.Body, MaxBackup)
	if err != nil {
		return nil, err
	}
	if headers.Get("Accept") == "application/octet-stream" {
		media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if media != "application/octet-stream" {
			return nil, errors.New("expected a binary backup")
		}
		return json.Marshal(b)
	}
	var envelope struct{ Data json.RawMessage }
	if json.Unmarshal(b, &envelope) != nil || len(envelope.Data) == 0 {
		return nil, errors.New("invalid panel response envelope")
	}
	return envelope.Data, nil
}

// Validate rejects invalid inputs before authentication or any mutation.
func (a Action) Validate(in Input) error {
	if a.Confirm && !in.Confirm {
		return invalid("%s requires explicit confirmation", a.ID)
	}
	for k := range in.Params {
		if !slices.Contains(a.Params, k) {
			return invalid("unknown parameter %q for %s", k, a.ID)
		}
	}
	for _, k := range a.Required {
		if strings.TrimSpace(in.Params[k]) == "" {
			return invalid("%s requires --%s", a.ID, k)
		}
	}
	if len(in.Body) > 0 && (len(a.Example) == 0 || !json.Valid(in.Body) || bytes.TrimSpace(in.Body)[0] != '{') {
		return invalid("%s does not accept this JSON body", a.ID)
	}
	if a.ID == "passkeys.delete" {
		if len(in.Body) == 0 && strings.TrimSpace(in.Params["id"]) == "" {
			return invalid("passkeys.delete requires --id or a JSON body")
		}
		if _, ok := in.Params["id"]; ok && len(in.Body) != 0 {
			return invalid("use --id or a JSON body for passkeys.delete")
		}
	}
	if len(a.Example) > 0 && len(in.Body) == 0 && a.ID != "setup.initialize" && a.ID != "passkeys.delete" {
		return invalid("%s requires a JSON object", a.ID)
	}
	switch a.ID {
	case "config.save", "profiles.save":
		if _, err := configSaveBody(in.Body); err != nil {
			return err
		}
	case "rules.create", "rules.update", "rules.delete":
		if _, err := applyMode(in.Params["apply"]); err != nil {
			return err
		}
	}
	if a.ID == "backups.import" {
		if len(in.Binary) == 0 || len(in.Binary) > MaxBackup {
			return invalid("expected a nonempty backup no larger than 32 MiB")
		}
	} else if in.Binary != nil {
		return invalid("%s does not accept binary input", a.ID)
	}
	return nil
}

func route(a Action, in Input) (string, error) {
	path := a.Path
	for _, k := range a.Required {
		segment := "{" + k + "}"
		if !strings.Contains(path, segment) {
			continue
		}
		v := in.Params[k]
		if v == "." || v == ".." || strings.ContainsAny(v, "/\\\r\n\x00") {
			return "", invalid("invalid path parameter %s", k)
		}
		path = strings.ReplaceAll(path, segment, url.PathEscape(v))
	}
	return path, nil
}

func queryPath(path string, p map[string]string, keys ...string) string {
	q := url.Values{}
	for _, k := range keys {
		if v := p[k]; v != "" {
			q.Set(k, v)
		}
	}
	if len(q) > 0 {
		return path + "?" + q.Encode()
	}
	return path
}

func (c *Client) Run(ctx context.Context, id string, in Input) (json.RawMessage, error) {
	a, ok := Lookup(id)
	if !ok {
		return nil, invalid("unknown panel action %q", id)
	}
	if err := a.Validate(in); err != nil {
		return nil, err
	}
	path, err := route(a, in)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if a.Method == "BROWSER" {
		return json.Marshal(map[string]string{"url": c.BrowserOrigin() + path})
	}
	switch id {
	case "setup.initialize", "passkeys.delete":
		return c.credentialAction(ctx, a, in)
	case "engines.list":
		return c.engineList(ctx)
	case "engines.check", "engines.install":
		return c.engineUpdate(ctx, a, path, in)
	case "profiles.validate":
		documentPath := strings.TrimSuffix(path, "/validate")
		_, legacy, err := c.profileDocument(ctx, documentPath, in.Params["id"])
		if err != nil {
			return nil, err
		}
		if legacy {
			path = "/config/validate"
		}
	case "profiles.config":
		data, _, err := c.profileDocument(ctx, path, in.Params["id"])
		return data, err
	case "rules.configured", "rules.create", "rules.update", "rules.delete":
		return c.savedRules(ctx, a, path, in)
	case "groups.delay", "providers.update-all":
		return c.batch(ctx, a, in)
	case "connections.summary", "connections.all", "connections.current", "connections.closed":
		return c.observe(ctx, a, in)
	}
	h := make(http.Header)
	switch id {
	case "backups.export":
		h.Set("Accept", "application/octet-stream")
		path = queryPath(path, in.Params, "includeAdminPassword", "includeProviderCaches", "includeDashboardUI")
	case "backups.import":
		h.Set("Content-Type", "application/octet-stream")
		h.Set("X-Backup-Filename", in.Params["filename"])
	case "fake-ip.update", "fake-ip.regenerate", "rule-lists.update", "rule-lists.delete":
		h.Set("If-Match", strconv.Quote(in.Params["revision"]))
	case "profiles.activate":
		in.Body = json.RawMessage(`{"confirmRestart":true}`)
	case "connections.reset-router":
		in.Body = json.RawMessage(`{"confirm":true}`)
	case "manager.status", "external.status":
		path = queryPath(path, in.Params, "checkUpdates")
	case "logs.core", "logs.system":
		path = queryPath(path, in.Params, "level", "limit")
	case "config.save", "profiles.save":
		in.Body, err = configSaveBody(in.Body)
		if err != nil {
			return nil, err
		}
	}
	data, err := c.call(ctx, a.Method, path, in, h)
	if err != nil {
		return nil, err
	}
	if id == "external.open" {
		var r record
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		u, _ := url.Parse(c.BrowserOrigin())
		port := u.Port()
		if port == "" {
			port = "80"
			if u.Scheme == "https" {
				port = "443"
			}
		}
		path := r.str("path")
		controller := r.str("controllerPath")
		if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || !strings.HasPrefix(controller, "/") {
			return nil, errors.New("invalid dashboard link")
		}
		q := url.Values{"protocol": {u.Scheme}, "hostname": {u.Hostname()}, "port": {port}, "secondaryPath": {controller}, "disableUpgradeCore": {"1"}}
		r["url"], _ = json.Marshal(c.BrowserOrigin() + path + "#/setup?" + q.Encode())
		return json.Marshal(r)
	}
	return project(a.ID, in.Params, data)
}
