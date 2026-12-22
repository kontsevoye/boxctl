// Package panelclient operates the authenticated boxctl panel API.
package panelclient

import (
	"encoding/json"
	"slices"
	"strings"
)

// Action describes a CLI, TUI or MCP operation. Path is relative to /api/v1.
// Example is an editable JSON body. Params are named string arguments.
type Action struct {
	ID          string          `json:"id"`
	Description string          `json:"description"`
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	Params      []string        `json:"params,omitempty"`
	Required    []string        `json:"required,omitempty"`
	Example     json.RawMessage `json:"example,omitempty"`
	Confirm     bool            `json:"confirm,omitempty"`
	Stream      bool            `json:"stream,omitempty"`
}

type Input struct {
	Params  map[string]string `json:"params,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
	Binary  []byte            `json:"binary,omitempty"`
	Confirm bool              `json:"confirm,omitempty"`
}

func action(id, method, path, description, params, example string) Action {
	a := Action{ID: id, Description: description, Method: method, Path: path}
	a.Confirm = strings.HasSuffix(method, "!")
	a.Method = strings.TrimSuffix(method, "!")
	for _, p := range strings.Fields(params) {
		key := strings.TrimSuffix(p, "!")
		a.Params = append(a.Params, key)
		if p != key {
			a.Required = append(a.Required, key)
		}
	}
	if example != "" {
		a.Example = json.RawMessage(example)
	}
	a.Stream = slices.Contains([]string{"dashboard.get", "logs.core", "logs.system", "connections.all", "connections.current", "connections.closed", "connections.summary"}, id)
	return a
}

const connectionParams = "id client address site network rule chain search sort order samples"

var catalog = []Action{
	action("status.get", "GET", "/status", "Show core health, resources, active profile, pending changes and guard state", "", ""),
	action("status.warnings", "GET", "/status", "List current manager and core warnings", "", ""),
	action("diagnostics.doctor", "GET", "/diagnostics/doctor", "Run manager health checks", "", ""),
	action("diagnostics.firewall", "GET", "/diagnostics/firewall", "Inspect firewall and capture state", "", ""),
	action("core.get", "GET", "/core", "Show the running core", "", ""),
	action("core.capabilities", "GET", "/core/capabilities", "Inspect available pages, features and actions", "", ""),
	action("core.reload", "POST!", "/core/reload", "Reload the running core configuration", "", ""),
	action("service.start", "POST", "/service/start", "Start the proxy service", "", ""),
	action("service.stop", "POST!", "/service/stop", "Stop the proxy service", "", ""),
	action("service.restart", "POST!", "/service/restart", "Restart the proxy service", "", ""),
	action("firewall.cleanup", "POST!", "/firewall/cleanup", "Remove boxctl firewall state", "", ""),
	action("dashboard.get", "GET", "/core/dashboard", "Inspect live traffic, mode, groups and providers", "", ""),
	action("dashboard.mode", "PUT", "/core/dashboard/mode", "Select the routing mode", "", "{\"mode\":\"rule\"}"),
	action("connections.summary", "GET", "/core/connections/stream", "Show connection counts, byte totals, memory and sample time", "samples", ""),
	action("connections.current", "GET", "/core/connections/stream", "Show active connections with details and filters", connectionParams, ""),
	action("connections.all", "GET", "/core/connections/stream", "Show active and recently closed connections", connectionParams, ""),
	action("connections.closed", "GET", "/core/connections/stream", "Show recently observed closed connections", connectionParams, ""),
	action("connections.close", "DELETE!", "/core/connections/{id}", "Close one core connection", "id!", ""),
	action("connections.close-all", "DELETE!", "/core/connections", "Close all connections owned by the active core", "", ""),
	action("connections.reset-router", "POST!", "/router/connections/reset", "Close core connections, flush router conntrack and retire offloaded flows", "", ""),
	action("groups.list", "GET", "/core/proxies", "List groups, selections and options", "group type search", ""),
	action("groups.get", "GET", "/core/proxies", "Inspect a single named group", "group!", ""),
	action("groups.select", "PUT", "/core/proxies", "Select a proxy in a group", "", "{\"group\":\"GROUP\",\"proxy\":\"PROXY\"}"),
	action("proxies.list", "GET", "/core/proxies", "List individual proxies with group, selection and delay", "group name provider type search", ""),
	action("proxies.get", "GET", "/core/proxies", "Inspect an individual proxy across groups", "name! group provider", ""),
	action("proxies.delay", "POST", "/core/proxies/delay", "Test an individual proxy latency", "", "{\"proxy\":\"PROXY\",\"url\":\"https://www.gstatic.com/generate_204\",\"timeoutMs\":5000}"),
	action("groups.delay", "POST", "/core/proxies/delay", "Test options in one group or all matching groups", "group type search", ""),
	action("providers.list", "GET", "/core/providers/{kind}", "Inspect proxy or rule providers", "kind! search", ""),
	action("providers.update", "PUT", "/core/providers/{kind}/{name}", "Refresh one provider", "kind! name!", ""),
	action("providers.update-all", "PUT", "/core/providers/{kind}/{name}", "Refresh each matching provider", "kind! search", ""),
	action("rules.list", "GET", "/core/rules", "Inspect effective runtime rules", "type action search", ""),
	action("rules.configured", "GET", "/profiles/{id}/config", "Read saved profile rules with revision and zero-based indices", "id!", ""),
	action("rules.create", "PUT", "/profiles/{id}/config", "Insert a native rule at index or append", "id! revision! index apply", "{\"rule\":\"DOMAIN,example.org,DIRECT\"}"),
	action("rules.update", "PUT", "/profiles/{id}/config", "Replace the indexed profile rule", "id! revision! index! apply", "{\"rule\":\"DOMAIN,example.org,DIRECT\"}"),
	action("rules.delete", "PUT!", "/profiles/{id}/config", "Remove the indexed profile rule", "id! revision! index! apply", ""),
	action("rules.converted", "GET", "/converted-rules", "Inspect rule conversion status and errors", "", ""),
	action("rule-lists.list", "GET", "/rule-lists", "List local rule lists", "engine", ""),
	action("rule-lists.get", "GET", "/rule-lists/{id}", "Read a rule list and revision", "id!", ""),
	action("rule-lists.create", "POST", "/rule-lists", "Create a rule list", "", "{\"name\":\"local\",\"format\":\"text\",\"enabled\":true,\"content\":\"example.org\"}"),
	action("rule-lists.update", "PUT", "/rule-lists/{id}", "Save revised plain-text rule-list content", "id! revision!", "{\"content\":\"example.org\"}"),
	action("rule-lists.delete", "DELETE!", "/rule-lists/{id}", "Delete the specified revision", "id! revision!", ""),
	action("rule-lists.attach", "POST", "/rule-lists/{id}/config", "Add the list as a provider in configuration", "id!", ""),
	action("fake-ip.get", "GET", "/fake-ip-whitelist", "Read manual and generated capture ranges and warnings", "", ""),
	action("fake-ip.update", "PUT", "/fake-ip-whitelist", "Save manual capture ranges", "revision!", "{\"manualContent\":\"\"}"),
	action("fake-ip.regenerate", "POST", "/fake-ip-whitelist/regenerate", "Regenerate captured address ranges", "revision!", ""),
	action("profiles.list", "GET", "/profiles", "List profiles and pending revisions", "engine", ""),
	action("profiles.get", "GET", "/profiles/{id}", "Read profile metadata", "id!", ""),
	action("profiles.create", "POST", "/profiles", "Import a remote or inline engine profile", "", "{\"engine\":\"mihomo\",\"name\":\"Local\",\"content\":\"rules: []\"}"),
	action("profiles.update", "PATCH", "/profiles/{id}", "Edit profile, refresh interval, or source settings", "id!", "{\"sourceEnabled\":true}"),
	action("profiles.activate", "POST!", "/profiles/{id}/activate", "Activate the profile and approve its required restart", "id!", ""),
	action("profiles.refresh", "POST", "/profiles/{id}/refresh", "Refresh a remote profile", "id!", ""),
	action("profiles.detach", "POST!", "/profiles/{id}/source/detach", "Detach the profile source", "id!", ""),
	action("profiles.delete", "DELETE!", "/profiles/{id}", "Delete a profile", "id!", ""),
	action("config.get", "GET", "/config", "Read the active legacy configuration", "", ""),
	action("config.validate", "POST", "/config/validate", "Validate active config and inspect diagnostics", "", "{\"content\":\"rules: []\"}"),
	action("config.save", "PUT", "/config", "Save, reload or restart with validated config", "", "{\"content\":\"rules: []\",\"revision\":\"REV\",\"apply\":\"save\"}"),
	action("profiles.config", "GET", "/profiles/{id}/config", "Read the profile editor document", "id!", ""),
	action("profiles.validate", "POST", "/profiles/{id}/config/validate", "Validate the profile and report diagnostics", "id!", "{\"content\":\"rules: []\"}"),
	action("profiles.save", "PUT", "/profiles/{id}/config", "Save, reload or restart with profile config", "id!", "{\"content\":\"rules: []\",\"revision\":\"REV\",\"apply\":\"save\"}"),
	action("subscriptions.list", "GET", "/proxy-subscriptions", "List subscriptions", "engine", ""),
	action("subscriptions.get", "GET", "/proxy-subscriptions/{id}", "Read subscription metadata", "id!", ""),
	action("subscriptions.create", "POST", "/proxy-subscriptions", "Add subscription URL or share links", "", "{\"name\":\"Upstream\",\"sourceUrl\":\"https://example.org/list\"}"),
	action("subscriptions.update", "PATCH", "/proxy-subscriptions/{id}", "Edit source, headers, interval or enabled state", "id!", "{\"enabled\":true}"),
	action("subscriptions.refresh", "POST", "/proxy-subscriptions/{id}/refresh", "Refresh one subscription", "id!", ""),
	action("subscriptions.delete", "DELETE!", "/proxy-subscriptions/{id}", "Delete one subscription", "id!", ""),
	action("settings.get", "GET", "/settings", "Read settings and rescan available interfaces", "", ""),
	action("settings.update", "PUT", "/settings", "Patch routing, DNS, UI, update or maintenance settings", "", "{\"language\":\"en\"}"),
	action("otel.get", "GET", "/settings/otel", "Read log export settings and delivery counters", "", ""),
	action("otel.update", "PUT!", "/settings/otel", "Save OTLP log settings. Token is write-only.", "", `{"revision":0,"enabled":false,"endpoint":"","minLevel":"info","includeCore":false}`),
	action("metrics.get", "GET", "/settings/metrics", "Read Prometheus exporter settings", "", ""),
	action("metrics.update", "PUT!", "/settings/metrics", "Save exporter settings. Enabling or rotating returns a one-time bearer token.", "", `{"revision":0,"enabled":false,"mode":"native","allowedCIDRs":"","url":"https://www.gstatic.com/generate_204","intervalSeconds":600,"timeoutSeconds":5,"proxyDetails":true,"clients":true,"domains":"off","clientDomains":false,"labelLimit":512,"rotateToken":false}`),
	action("management.get", "GET", "/settings/management", "Inspect saved UCI options and pending restart", "", ""),
	action("management.update", "PUT", "/settings/management", "Save the full management settings document and revision", "", "{\"revision\":\"REV\",\"publicOrigin\":\"\",\"allowedHosts\":\"\",\"tlsCertificate\":\"\",\"tlsKey\":\"\"}"),
	action("management.apply", "POST!", "/settings/management/apply", "Apply the saved management revision and restart", "", "{\"revision\":\"REV\"}"),
	action("engines.list", "GET", "/engines", "List installed engines and capabilities", "", ""),
	action("engines.check", "GET", "/engines/{engine}/update", "Check for an engine release", "engine!", ""),
	action("engines.install", "POST!", "/engines/{engine}/update", "Install or update an engine", "engine!", ""),
	action("manager.status", "GET", "/manager/update", "Inspect update jobs or check for a release", "checkUpdates", ""),
	action("manager.update", "POST!", "/manager/update", "Queue a manager update with explicit restart policy", "", "{\"allowFullRestart\":false}"),
	action("external.status", "GET", "/external-dashboard", "Inspect external dashboard availability or check for update", "checkUpdates", ""),
	action("external.install", "POST", "/external-dashboard/install", "Install the external dashboard", "", ""),
	action("external.update", "POST", "/external-dashboard/update", "Update the external dashboard", "", ""),
	action("external.open", "GET", "/external-dashboard/open", "Obtain the authorized dashboard link", "", ""),
	action("logs.core", "GET", "/core/logs", "Read or follow core log entries", "limit level component search", ""),
	action("logs.system", "GET", "/logs/system", "Read or follow system log entries", "limit level component search", ""),
	action("backups.export", "GET", "/backups/export", "Export a backup with selected components", "includeAdminPassword includeProviderCaches includeDashboardUI", ""),
	action("backups.import", "POST!", "/backups/import", "Restore a binary backup; sessions may expire", "filename", ""),
	action("passkeys.list", "GET", "/settings/passkeys", "Inspect passkeys and registration availability", "", ""),
	action("passkeys.delete", "DELETE!", "/settings/passkeys", "Remove a passkey with fresh password verification", "id", "{\"id\":\"ID\",\"password\":\"\"}"),
	action("auth.passkey", "BROWSER", "/login", "Open the panel login page for an origin-bound passkey ceremony", "", ""),
	action("passkeys.register", "BROWSER", "/settings?section=passkeys", "Open panel settings to register a passkey with the browser authenticator", "", ""),
	action("auth.session", "GET", "/auth/session", "Inspect the authenticated identity and expiry", "", ""),
	action("auth.logout", "POST", "/auth/logout", "End the current panel session", "", ""),
	action("setup.status", "GET", "/setup", "Check first-run administrator setup", "", ""),
	action("setup.initialize", "POST!", "/setup", "Initialize the first administrator with the provisioned password", "", "{\"password\":\"\"}"),
}

func Actions() []Action {
	out := slices.Clone(catalog)
	for i, a := range out {
		out[i] = a.clone()
	}
	return out
}

func (a Action) clone() Action {
	a.Params = slices.Clone(a.Params)
	a.Required = slices.Clone(a.Required)
	a.Example = slices.Clone(a.Example)
	return a
}

func Lookup(id string) (Action, bool) {
	for _, a := range catalog {
		if a.ID == id {
			return a.clone(), true
		}
	}
	return Action{}, false
}
