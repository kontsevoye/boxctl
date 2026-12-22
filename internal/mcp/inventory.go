package mcp

import "github.com/kontsevoye/boxctl/internal/web"

// Each entry selects a fixed catalogue action and the arguments an MCP client
// may supply. Shared operations keep the same names, parameters and semantics.
func inventory() []toolSpec {
	id := stringField("id", "Identifier returned by the corresponding list tool.")
	revision := stringField("revision", "Current revision returned by the read tool.")
	content := stringField("content", "Complete candidate native configuration as text.")
	apply := enumField("apply", "What to do after saving the profile.", "save", "reload", "restart")
	index := integerField("index", "Zero-based rule position in the saved profile.", 0, 2147483647)
	rule := field{name: "rule", schema: map[string]any{"oneOf": []map[string]any{{"type": "string", "minLength": 1}, {"type": "object", "minProperties": 1}}, "description": "A native Mihomo rule string or a native sing-box route rule object."}}
	group := stringField("group", "Exact proxy group name returned by the group list.")
	proxy := stringField("proxy", "Exact proxy option name.")
	name := stringField("name", "Name of the requested resource.")
	listText := textField("content", "Complete contents of the plain-text local rule list. An empty string clears the list.")
	listFormat := enumField("format", "Managed rule list format.", "text")
	listEnabled := optional(field{name: "enabled", schema: map[string]any{"type": "boolean", "const": true, "description": "Managed local lists are always enabled."}})
	listEngine := optional(enumField("engine", "Engine for managed local lists and subscriptions.", "mihomo"))
	kind := enumField("kind", "Provider category.", "proxy", "rule")
	engine := enumField("engine", "Proxy engine identifier.", "mihomo", "sing-box")
	search := optional(stringField("search", "Case-insensitive search pattern. Accepts a regular expression."))
	typeFilter := optional(stringField("type", "Filter by type."))
	logs := []field{optional(integerField("limit", "Maximum number of entries.", 1, 1000)), optional(stringField("level", "Filter by log severity.")), optional(stringField("component", "Filter by logging component.")), search}
	groups := []field{optional(group), typeFilter, search}
	check := []field{optional(boolField("checkUpdates", "Query the upstream release source."))}
	samples := optional(integerField("samples", "Snapshots to observe before returning the latest one. Defaults to 1.", 1, 240))
	sourceURL := optional(stringField("sourceUrl", "HTTPS source URL. Supply one source per operation."))
	links := optional(stringField("shareLinks", "Inline share links. Supply one source per operation."))
	interval := optional(integerField("updateIntervalHours", "Automatic refresh interval in hours.", 1, 168))
	autoInterval := optional(boolField("updateIntervalAuto", "Use the refresh interval suggested by the source."))
	headers := optional(field{name: "headers", schema: map[string]any{"type": "object", "additionalProperties": map[string]string{"type": "string"}, "description": "Write-only request headers."}})
	connections := []field{
		optional(id), optional(stringField("client", "Filter by source client IP or hostname.")),
		optional(stringField("address", "Filter by source or destination address.")), optional(stringField("site", "Filter by site or host.")),
		optional(stringField("network", "Filter by transport or connection type, such as tcp or udp.")), optional(stringField("rule", "Filter by matched routing rule.")),
		optional(stringField("chain", "Filter by proxy chain or outbound.")), search,
		optional(enumField("sort", "Sort field; defaults to download rate.", "host", "type", "rule", "chains", "downloadRate", "uploadRate", "download", "upload", "started")), optional(enumField("order", "Sort order.", "asc", "desc")),
		samples,
	}
	return []toolSpec{
		{"status.get", "", nil},
		{"status.warnings", "", nil},
		{"diagnostics.doctor", "Run the panel's fixed doctor checks. Read each named check and its ok field.", nil},
		{"diagnostics.firewall", "Inspect firewall diagnostics and their ok field.", nil},
		{"logs.system", "", logs},
		{"logs.core", "", logs},
		{"config.get", "Read the active profile's native configuration text and revision. Content can include upstream credentials.", nil},
		{"config.validate", "", []field{content}},
		{"config.save", "Save the active profile using its current revision and explicit apply mode.", []field{content, revision, apply}},
		{"rules.list", "", []field{typeFilter, optional(stringField("action", "Filter by rule action or outbound.")), search}},
		{"rules.configured", "", []field{id}},
		{"rules.create", "", []field{id, revision, optional(index), optional(apply), rule}},
		{"rules.update", "", []field{id, revision, index, optional(apply), rule}},
		{"rules.delete", "", []field{id, revision, index, optional(apply)}},
		{"rules.converted", "", nil},
		{"rule-lists.list", "", []field{optional(engine)}},
		{"rule-lists.get", "", []field{id}},
		{"rule-lists.create", "Create a local Mihomo rule list.", []field{name, listFormat, listText, listEngine, listEnabled}},
		{"rule-lists.update", "Replace a local rule list at the specified revision.", []field{id, revision, listText, optional(stringField("name", "Existing name of this list; the panel keeps names immutable.")), optional(listFormat), listEnabled}},
		{"rule-lists.delete", "", []field{id, revision}},
		{"rule-lists.attach", "", []field{id}},
		{"groups.list", "", groups},
		{"groups.get", "", []field{group}},
		{"groups.select", "", []field{group, proxy}},
		{"groups.delay", "", groups},
		{"proxies.list", "", []field{optional(group), optional(name), optional(stringField("provider", "Filter by provider.")), typeFilter, search}},
		{"proxies.get", "", []field{name, optional(group), optional(stringField("provider", "Filter by provider."))}},
		{"proxies.delay", "", []field{proxy, optional(stringField("provider", "Provider that owns this proxy.")), stringField("url", "HTTP(S) URL to use for the latency check."), integerField("timeoutMs", "Timeout in milliseconds.", 1, 60000)}},
		{"providers.list", "", []field{kind, search}},
		{"providers.update", "", []field{kind, name}},
		{"providers.update-all", "", []field{kind, search}},
		{"connections.summary", "Read current and retained closed counts, byte totals, memory usage and the sample time.", []field{samples}},
		{"connections.current", "", connections},
		{"connections.closed", "", connections},
		{"connections.all", "", connections},
		{"connections.close", "Close one connection in the running proxy core by its exact ID.", []field{id}},
		{"connections.close-all", "Close all connections owned by the running proxy core.", nil},
		{"connections.reset-router", "Close core connections, flush router-wide conntrack and retire nftables flow offload. This can interrupt LAN and management connections. Inspect status, core, conntrack and offload in the result.", nil},
		{"engines.list", "", nil},
		{"engines.check", "", []field{engine}},
		{"engines.install", "", []field{engine}},
		{"core.get", "", nil},
		{"core.capabilities", "", nil},
		{"core.reload", "", nil},
		{"service.start", "", nil},
		{"service.stop", "", nil},
		{"service.restart", "", nil},
		{"firewall.cleanup", "", nil},
		{"dashboard.get", "", nil},
		{"dashboard.mode", "", []field{enumField("mode", "Core routing mode.", "rule", "global", "direct")}},
		{"profiles.list", "", []field{optional(engine)}},
		{"profiles.get", "", []field{id}},
		{"profiles.create", "", []field{name, optional(engine), optional(content), sourceURL, interval}},
		{"profiles.update", "", []field{id, optional(name), optional(enumField("engine", "Existing engine of this profile.", "mihomo", "sing-box")), optional(content), sourceURL, interval, autoInterval, optional(boolField("sourceEnabled", "Enable remote source refreshes."))}},
		{"profiles.activate", "Activate the profile and permit the core restart if required.", []field{id}},
		{"profiles.refresh", "", []field{id}},
		{"profiles.detach", "", []field{id}},
		{"profiles.delete", "", []field{id}},
		{"profiles.config", "Read this profile's native configuration, which may contain upstream credentials.", []field{id}},
		{"profiles.validate", "", []field{id, content}},
		{"profiles.save", "", []field{id, revision, content, apply}},
		{"settings.get", "", nil},
		{"settings.update", "", documentFields[web.SettingsPatch]()},
		{"otel.get", "", nil},
		{"otel.update", "Send new redacted logs to a trusted OTLP endpoint. A stored token cannot move to another endpoint.", []field{
			integerField("revision", "Revision from otel.get.", 0, 2147483647),
			boolField("enabled", "Enable log delivery."), textField("endpoint", "Full OTLP/HTTP logs URL."),
			enumField("minLevel", "Minimum severity.", "debug", "info", "warn", "error"), boolField("includeCore", "Include core logs, which may contain domains and IPs."),
			optional(stringField("token", "Write-only bearer token.")), optional(boolField("clearToken", "Remove the stored token.")),
		}},
		{"metrics.get", "", nil},
		{"metrics.update", "Save the full exporter document. Enabling or rotating returns a sensitive one-time bearer token.", []field{
			integerField("revision", "Revision from metrics.get.", 0, 2147483647),
			boolField("enabled", "Enable the exporter."), textField("allowedCIDRs", "Comma-separated network prefixes or empty."),
			enumField("mode", "Check policy.", "native", "automatic", "active"), stringField("url", "HTTPS check URL without credentials or query."),
			integerField("intervalSeconds", "Freshness or check interval.", 30, 86400), integerField("timeoutSeconds", "Check timeout.", 1, 15),
			boolField("proxyDetails", "Export individual proxy metrics."), boolField("clients", "Export client IPs."),
			enumField("domains", "Domain detail.", "off", "registered", "full"), boolField("clientDomains", "Include client and domain pairs."),
			integerField("labelLimit", "Traffic label combination cap.", 1, 4096), optional(boolField("rotateToken", "Revoke current token and issue a new one.")),
		}},
		{"management.get", "", nil},
		{"management.update", "Save the complete management access configuration using its revision.", []field{revision,
			textField("publicOrigin", "Externally visible panel origin, or an empty string."),
			textField("allowedHosts", "Comma-separated allowed host names, or an empty string."),
			textField("tlsCertificate", "Router path of the TLS certificate, or an empty string."),
			textField("tlsKey", "Router path of the TLS private key, or an empty string."),
			optional(enumField("captureGuard", "Independent traffic guard policy.", "enforce", "off")),
		}},
		{"management.apply", "", []field{revision}},
		{"manager.status", "", check},
		{"manager.update", "", []field{boolField("allowFullRestart", "Allow a full restart if a connection-preserving handoff is unavailable.")}},
		{"fake-ip.get", "", nil},
		{"fake-ip.update", "", []field{revision, textField("manualContent", "Manual CIDRs, one per line.")}},
		{"fake-ip.regenerate", "", []field{revision}},
		{"subscriptions.list", "", []field{optional(engine)}},
		{"subscriptions.get", "", []field{id}},
		{"subscriptions.create", "", []field{name, listEngine, links, sourceURL, interval, headers}},
		{"subscriptions.update", "", []field{id, optional(name), sourceURL, links, interval, autoInterval, headers, optional(boolField("enabled", "Enable this subscription."))}},
		{"subscriptions.refresh", "", []field{id}},
		{"subscriptions.delete", "", []field{id}},
		{"external.status", "", check},
		{"external.install", "", nil},
		{"external.update", "", nil},
		{"external.open", "Get the panel-origin dashboard URL for a browser with an authorized session.", nil},
		{"passkeys.list", "Read registered passkey metadata.", nil},
		{"passkeys.delete", "Delete a registered passkey by ID. The panel verifies the administrator password from this MCP host's private credential file.", []field{id}},
		{"auth.session", "Read session identity and expiry.", nil},
		{"auth.logout", "Log this process out of the panel. Restart MCP to authenticate again.", nil},
		{"auth.passkey", "Get the panel login URL for an interactive browser passkey ceremony.", nil},
		{"passkeys.register", "Get the panel settings URL for interactive passkey registration.", nil},
		{"setup.status", "Read panel bootstrap status.", nil},
		{"setup.initialize", "Create the first panel administrator using this MCP host's private credential file. Available in one-time setup mode.", nil},
		{"backups.export", "Save a private backup to the configured backup directory. Returns its archive ID and size.", []field{optional(boolField("includeAdminPassword", "Include the panel password record.")), optional(boolField("includeProviderCaches", "Include cached provider data.")), optional(boolField("includeDashboardUI", "Include external dashboard files."))}},
		{"backups.import", "Restore a private backup by archive ID. The panel may revoke existing sessions.", []field{{name: "archiveId", schema: map[string]any{"type": "string", "pattern": archiveID.String(), "description": "Opaque ID returned by backups_export."}}}},
	}
}
