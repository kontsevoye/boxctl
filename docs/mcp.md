# Boxctl over MCP

Run `boxctl mcp stdio` on the computer running the MCP client. The process reads MCP messages on stdin, writes replies on stdout, and contacts one configured Boxctl panel over HTTP(S). It uses the same fixed action catalogue, password login, session cookie and CSRF token as the remote CLI.

## Connect from a Mac

Build the native binary from the same Boxctl release source as the panel. From the repository root, run `npm ci --prefix frontend` and `make build`. Use the absolute path to the resulting `bin/boxctl` in the MCP host configuration.

Use the existing panel administrator password. For a new, uninitialized panel, choose its initial administrator password instead. Run this command in a trusted terminal on the MCP host to create the owner-only file. It fails if the destination already exists.

```sh
python3 - <<'PY'
from getpass import getpass
import os
from pathlib import Path

directory = Path.home() / ".config" / "boxctl"
directory.mkdir(mode=0o700, parents=True, exist_ok=True)
password = getpass("Boxctl panel password: ")
with os.fdopen(os.open(directory / "panel-password",
                       os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
    out.write(password + "\n")
PY
```

Register the server with a host that supports stdio. Replace the three example paths/addresses with your binary path, panel origin and password-file path. For a remote panel, use its HTTPS origin and trust its certificate authority on the Mac. For a private CA you can instead set `BOXCTL_CA_FILE` to an absolute path to its PEM certificate bundle.

```json
{
  "mcpServers": {
    "boxctl": {
      "command": "/Users/you/src/boxctl/bin/boxctl",
      "args": ["mcp", "stdio"],
      "env": {
        "BOXCTL_URL": "https://panel.example.net",
        "BOXCTL_PASSWORD_FILE": "/Users/you/.config/boxctl/panel-password"
      }
    }
  }
}
```

The client starts the process unattended. On startup it reads the password file and logs in. Failed login prevents a session from opening. To reconnect after a session expires or the panel address changes, restart the MCP process with the current settings. The stdio client acts with the panel account's administrator permissions. Configuration-reading tools can return native profile content containing upstream credentials.

### Use the installed router binary over SSH

The Mac can also run the installed release binary through SSH. Configure an SSH host alias such as `boxctl-router`, authorize the operator's key, and verify and record the router's SSH host key in `known_hosts` through a trusted channel. Confirm that the SSH account can run the binary and read its owner-only password file on the router. Provision the existing panel password there once, using a trusted terminal. Use the actual panel listener address. This example assumes the panel accepts HTTP on router loopback port 9091. For a TLS-only listener, use its trusted HTTPS origin and configure `BOXCTL_CA_FILE` on the router if needed.

```json
{
  "mcpServers": {
    "boxctl": {
      "command": "/usr/bin/ssh",
      "args": ["-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "boxctl-router", "BOXCTL_URL=http://127.0.0.1:9091 BOXCTL_PASSWORD_FILE=/private/path/panel-password exec /opt/boxctl/bin/boxctl mcp stdio"]
    }
  }
}
```

### Initialize a new panel

Start a one-time MCP process with `boxctl mcp stdio --setup`, using the intended panel origin, CA and private password file. The panel must report that initial setup is required. This mode exposes only `boxctl_setup_status` and `boxctl_setup_initialize`. Call the latter with `{"confirm":true}`. The panel creates the first administrator and refuses subsequent attempts, including concurrent claims. After success, stop that process and start ordinary `boxctl mcp stdio` to log in. An already initialized panel rejects a new setup-mode session.

## Tool inventory

Each name below takes the prefix `boxctl_`. For example, call `boxctl_status_get` with `{}`. MCP `tools/list` returns the complete per-tool input schema, including required arguments, enums and confirmation requirements. Unknown arguments, invalid types and invalid source combinations are rejected before contacting the panel. A successful tool call returns an object with `data` in both structured content and the JSON text fallback. On a panel error, inspect `isError` and the error message. Partial operation results retain their component data.

| Area | Tool names after `boxctl_` | Operations |
| --- | --- | --- |
| Status | `status_get`, `status_warnings`, `core_get`, `core_capabilities` | Read manager and core health, capabilities and warnings. |
| Diagnostics | `diagnostics_doctor`, `diagnostics_firewall`, `logs_system`, `logs_core` | Read fixed doctor checks, firewall inspection and filtered log entries. Inspect the doctor report’s named checks and the firewall report’s `ok` field. Logs accept a `component` filter. |
| Active configuration | `config_get`, `config_validate`, `config_save` | Read native text and revision, validate a candidate, then persist using an explicit `save`, `reload` or `restart` mode. |
| Profile configuration | `profiles_config`, `profiles_validate`, `profiles_save` | Edit a named profile with its ID and current revision. |
| Routing rules | `rules_list`, `rules_configured`, `rules_create`, `rules_update`, `rules_delete`, `rules_converted` | Filter effective core rules, read or edit native rules in a saved profile by revision and zero-based index, inspect converted rule sets. |
| Managed local lists | `rule_lists_list`, `rule_lists_get`, `rule_lists_create`, `rule_lists_update`, `rule_lists_delete`, `rule_lists_attach` | Manage text lists and attach them as rule providers. Use the current revision for updates and deletes. Local lists are Mihomo text lists with immutable names and always report `enabled: true`. An update replaces the content, including an empty string. Callers may repeat the current name and format. |
| Dashboard and selection | `dashboard_get`, `dashboard_mode`, `groups_list`, `groups_get`, `groups_select`, `groups_delay` | Inspect dashboard, filter groups, select an option, test group latency or set routing mode. |
| Proxies and providers | `proxies_list`, `proxies_get`, `proxies_delay`, `providers_list`, `providers_update`, `providers_update_all` | Inspect individual proxies and providers, test latency, refresh providers. |
| Connection listings | `connections_summary`, `connections_current`, `connections_closed`, `connections_all` | Read counts, traffic totals, memory usage and sample time, or observe finite snapshots of active connections and closures. Filter by ID, client, address, site, network, rule, chain or search text, and choose sorting and sample count. The default is the latest panel snapshot. A larger `samples` value returns the last of that many snapshots. The panel samples approximately once per second and retains the latest 500 observed closures in memory, even while the MCP client is disconnected. Core start, reload, restart, engine switch or manager restart begins a new history. Connections that start and end between samples can be missed. |
| Connection management | `connections_close`, `connections_close_all`, `connections_reset_router` | Close one core connection by ID, close all core-owned connections, or reset router-wide connection tracking. Each requires `confirm: true`. Router-wide reset can interrupt unrelated LAN and management flows. |
| Service and firewall | `service_start`, `service_stop`, `service_restart`, `core_reload`, `firewall_cleanup` | Control the proxy service and clean up Boxctl-owned firewall state. |
| Profiles | `profiles_list`, `profiles_get`, `profiles_create`, `profiles_update`, `profiles_activate`, `profiles_refresh`, `profiles_detach`, `profiles_delete` | Manage profiles, activate one or manage its remote source. |
| Subscriptions | `subscriptions_list`, `subscriptions_get`, `subscriptions_create`, `subscriptions_update`, `subscriptions_refresh`, `subscriptions_delete` | Manage subscription sources, options and refreshes. |
| Panel and routing settings | `settings_get`, `settings_update`, `fake_ip_get`, `fake_ip_update`, `fake_ip_regenerate` | Review settings, patch typed preferences and manage fake-IP capture ranges. |
| OpenTelemetry | `otel_get`, `otel_update` | Read delivery counters or configure [remote logs](otel.md). Use the panel to keep tokens out of agent history. |
| Prometheus | `metrics_get`, `metrics_update` | Read or replace the [exporter settings](metrics.md) with the current revision and confirmation. Enabling or rotating exposes a one-time bearer token to the MCP client. Use the panel for issuance if the client must not see the token. |
| Management access | `management_get`, `management_update`, `management_apply` | Read saved access settings, save the full document including its `captureGuard` policy (`enforce` or `off`) and revision, and explicitly apply the saved revision by restarting management. |
| Engine and manager updates | `engines_list`, `engines_check`, `engines_install`, `manager_status`, `manager_update` | Inspect and update engines or the manager using its explicit restart policy. |
| External dashboard | `external_status`, `external_install`, `external_update`, `external_open` | Inspect and manage the installed external dashboard. |
| Backups | `backups_export`, `backups_import` | Export to a private file on the MCP host and restore by archive ID with explicit confirmation. |
| Authentication | `auth_session`, `auth_logout`, `setup_status`, `setup_initialize`, `passkeys_list`, `passkeys_delete`, `auth_passkey`, `passkeys_register` | Inspect the session, end it, initialize the first administrator in setup mode, or manage registered passkeys. The browser handles interactive passkey login and registration. |

The inventory covers all 93 catalogue actions across the two modes. In an authenticated session, call `boxctl_passkeys_list` to obtain the key ID, then `boxctl_passkeys_delete` with that ID and `confirm: true`. The process rereads `BOXCTL_PASSWORD_FILE` for fresh password verification on each deletion. Passwords and credential paths belong in trusted host configuration. The tools accept neither as arguments. Passkey login and registration return the panel URL for the user to complete WebAuthn verification, such as a security-key touch or biometric prompt.

## Router-wide reset results

`boxctl_connections_reset_router` returns the overall `status` and individual `core`, `conntrack` and `offload` outcomes under `data`. A `complete` reset requires a successful core close, a kernel-confirmed conntrack flush and confirmation that nftables flow offload was retired (`retired`) or absent (`none`). If retirement cannot be confirmed, `offload` is `failed`. For example, even with `core: "closed"` and `conntrack: "flushed"`, an offload failure yields `status: "partial"` and `isError: true`. Both partial and failed calls retain the component results in structured content and the JSON text fallback.

An older panel can return `status: "complete"` with no `offload` field. MCP reports `isError: true` for missing, unknown or contradictory component evidence and preserves the panel's original data. Interpreting a result never retries the reset.

If a panel repeats a required key or uses a case variant such as `Offload`, the result is ambiguous. MCP sets `isError: true` and `data: null`, and returns the original panel data object as a JSON string in `rawReport`. Both output formats preserve the exact field names, order and competing values there.

## Backup files

Set `BOXCTL_BACKUP_DIR` to the absolute path of an existing private directory on the MCP host (mode `0700`). Keep this directory dedicated to Boxctl backups. Each export creates an owner-only `<archiveId>.tar.gz` file and returns its ID and byte count. Both directions use the panel's 32 MiB limit. Optional export flags select provider caches, dashboard files and the administrator password record. Archives can contain credentials. Restore takes the ID from an export and `confirm: true`. The process reads a regular owner-only file in that directory after checking its identity. Symlinks are rejected. A successful restore can revoke sessions.

## Example calls

| Tool | Arguments |
| --- | --- |
| `boxctl_connections_current` | `{"network":"tcp","site":"example.org"}` |
| `boxctl_rules_list` | `{"type":"DOMAIN","search":"example.org"}` |
| `boxctl_groups_select` | `{"group":"Auto","proxy":"Node 2"}` |
| `boxctl_rule_lists_create` | `{"name":"test-sites","format":"text","content":"DOMAIN,example.org"}` |
| `boxctl_rule_lists_update` | `{"id":"test-sites","revision":"<current revision>","content":"DOMAIN,example.net"}` |
| `boxctl_connections_close` | `{"id":"<core connection ID>","confirm":true}` |

## Run the isolated client tests

After building the frontend, run `go test -count=1 -run '^TestMCP(AuthenticatedStdio|CredentialTools)$' ./cmd/boxctl`. The tests build native Boxctl and launch it through the Go MCP client's command transport against a loopback HTTPS panel with a temporary CA, disposable state and private generated passwords. They cover first-run setup, authenticated reads and writes, and passkey deletion with fresh password verification.
