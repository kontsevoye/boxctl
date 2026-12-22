# Operating the panel from a terminal

`boxctl panel` runs one action against a manager. `boxctl remote` is an alias.
`boxctl tui` opens the interactive Bubble Tea client. Both use the same action
catalog, cookie authentication, CSRF checks and revision handling. The
existing local commands, including `doctor`, `config validate`, `fw` and
`self-update`, keep their original syntax and operate on the local machine.

## macOS client and unattended access

Build the **native Mac executable** from a release tag that includes
`boxctl panel`. Set `BOXCTL_TAG` to the chosen tag. Use the Go version from
`go.mod`, Node.js 24 and npm, or enter the repository's Nix development shell.

```sh
git clone --branch "${BOXCTL_TAG:?set BOXCTL_TAG to the release tag}" --depth 1 \
  https://github.com/kontsevoye/boxctl.git
cd boxctl
npm ci --prefix frontend
make build VERSION="$BOXCTL_TAG" COMMIT="$(git rev-parse --short HEAD)"
mkdir -p "$HOME/.local/bin"
install -m 755 bin/boxctl "$HOME/.local/bin/boxctl"
export PATH="$HOME/.local/bin:$PATH"
boxctl version --json
boxctl panel actions --json
```

Set the HTTPS origin of the router's management panel. Go verifies the server
name and certificate chain. For a private CA set `BOXCTL_CA_FILE` to its PEM
certificate bundle, obtained through your trusted administrative channel.
Prepare the administrator password file once. For example, on macOS, if the
password is already in a Keychain generic-password item named `boxctl-panel`,
the following writes a private file without printing its contents.

```sh
export BOXCTL_URL=https://router.example.org
export BOXCTL_PASSWORD_FILE="$HOME/.config/boxctl/admin-password"
# Optional for a private certificate authority
export BOXCTL_CA_FILE="$HOME/.config/boxctl/router-ca.pem"

install -d -m 700 "$HOME/.config/boxctl"
(umask 077
 tmp=$(mktemp "$HOME/.config/boxctl/.password.XXXXXX") || exit 1
 trap 'rm -f "$tmp"' EXIT
 security find-generic-password -s boxctl-panel -w > "$tmp" &&
   mv "$tmp" "$BOXCTL_PASSWORD_FILE")
```

The credential can also be provisioned by a secret manager as a regular
0400 or 0600 file owned by the account running boxctl. Store the existing
administrator password on one line, or choose the initial password for a
fresh manager. Each authenticated
CLI process logs in once at `POST /api/v1/auth/login`, retains its issued
cookie in memory, and sends the session CSRF token on writes. A scheduled
job needs only the executable, these environment variables and the provisioned files. No cookie,
password or CSRF token belongs in its arguments. The manager enforces its
normal login limits and session expiration.

```sh
boxctl panel auth session
boxctl panel status get
boxctl panel status warnings
boxctl panel diagnostics doctor
boxctl panel connections closed --site example.org
```

### First administrator and passkey removal

Provision the origin, trust material and password file above once. For first
setup by DNS name, the manager must allow the requested setup hostname. Read the
setup status. When it returns `{"required":true}`, initialize the account using
the chosen password in the same file, then verify an authenticated session.

```sh
boxctl panel setup.status
boxctl panel setup.initialize --confirm
boxctl panel auth.session
```

Setup returns `{"required":false}`; repeating it returns HTTP 409. On an
initialized manager, start with `auth.session`. For passkey removal, select
the enrolled credential ID from the list and supply it as the only identifier.

```sh
boxctl panel passkeys.list
boxctl panel passkeys.delete --id "${PASSKEY_ID:?set the enrolled credential ID}" --confirm
boxctl panel passkeys.list
```

The client reads the protected password file again for deletion. The manager
checks that password under the credential lock alongside the current passkey,
in addition to checking the session and CSRF token. A successful deletion
returns `null`. These operations run unattended and require no browser login.
For MCP use `boxctl mcp stdio --setup` for first setup, then `boxctl mcp stdio`
for authenticated operations with the same environment. See [MCP](mcp.md).

For a plain HTTP panel reachable through SSH, forward a loopback port to
the router's **actual listening** address. For example, with the SSH host key
already verified and the router listening on its LAN address:

```sh
ssh -N -o BatchMode=yes -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:19091:192.168.1.1:9091 admin@router.example.org
```

Keep the tunnel open. In a second terminal or job set
`BOXCTL_URL=http://127.0.0.1:19091` and the private password file, then use
the same commands. The client permits cleartext HTTP on loopback. A manager
configured with a fixed HTTPS public origin or Secure cookies requires
access through that HTTPS hostname and port.

Both transports were exercised on Apple Silicon using a native Mac build and
a disposable, authenticated panel. The HTTPS check trusted the fixture CA,
performed revisioned writes, and checked command exit codes. The tunnel check
used an ephemeral Ed25519 client key, a pinned test SSH host key and the
loopback HTTP origin. `boxctl panel auth session --json` returned an
authenticated identity, exit 0 and empty stderr through the forwarded port.

## Commands, inputs and results

`boxctl panel actions --json` lists every ID, required and optional parameters,
body example, stream support and confirmation flag. `boxctl panel groups.select
--help` describes one. A dotted ID and two command words are interchangeable.

```sh
boxctl panel groups list --type Selector
boxctl panel groups get --group Office
boxctl panel proxies get --name East --provider upstream
printf '%s\n' '{"group":"Office","proxy":"East"}' |
  boxctl panel groups select --body-file -
boxctl panel connections all --client workstation --site example.org \
  --address 2001:db8::10 --sort download --order desc
boxctl panel connections current --id CONNECTION_ID
boxctl panel connections closed --samples 5
boxctl panel logs system --level warn --component gateway --watch
boxctl panel profiles validate --id mihomo:office --body-file draft.json
boxctl panel backups export --output ./router-backup.bin
boxctl panel backups import --input ./router-backup.bin --confirm
```

* A completed command emits a single JSON value on stdout. A successful empty
  response is `null`. `--watch` emits one JSON value per line until interrupted.
  Returned config, backups, logs and endpoint details can be sensitive.
* Exit **0** means success, **1** means an operational, authentication,
  network, HTTP or semantic failure, and **2** means invalid command input
  or missing confirmation. Errors go to stderr. Invalid config diagnostics,
  unhealthy diagnostic checks, mixed batch results and partial/failed router
  resets retain their structured result on stdout and return **1**.
* Use `--body-file FILE` or `--body-file -` for JSON request objects, including
  nested settings and multiline profile content. Password-bearing body files for
  `setup.initialize` and `passkeys.delete` must be owner-only regular files
  (0600 or 0400). Both accept stdin. Binary backup import uses
  `--input FILE|-`. Export with `--output FILE` creates a new 0600 archive
  and reports its path and size as JSON. Without a file, export returns a
  JSON string containing the standard base64-encoded archive.
* `connections.close --id ID --confirm` affects one core connection.
  `connections.close-all --confirm` closes connections owned by the active
  core. `connections.reset-router --confirm` separately requests a core
  close, router conntrack flush and offload retirement. Its result has `status`,
  `core`, `conntrack` and `offload`. Offload reports `retired`, `none` or `failed`.
  Exit 0 requires `complete`, `closed`, `flushed` and either `retired` or
  `none`. Older managers can omit offload verification. Missing, unknown or
  contradictory outcomes retain the original JSON and return exit 1. Each of
  the four lowercase keys must occur exactly once with a string value. Duplicate
  keys and case aliases make the affected outcome ambiguous. Additional fields
  are accepted. The
  client issues one confirmed request. Inspect the result before retrying.
* WebAuthn sign-in and enrollment require the operator's authenticator at the
  panel origin. `auth.passkey` and `passkeys.register` return the browser URL
  for that step. The resulting authenticated session belongs to that browser.
  CLI and MCP unattended access uses the existing administrator password.

## Connections and rule edits

The all, current and closed views each read **one** connection snapshot by
default, including closures already retained by the server. Rows have
`state: current|closed` plus the original source, destination, times,
rules, chains, counters and rates. The manager samples roughly once per
second and retains the most recent 500 observed closures in memory without
a time-based expiry. Starting/adopting an engine, a successful reload,
restart, engine switch or manager restart starts a new history. Connections
that open and close between samples can be missed. Older managers whose
history is local to each stream can only report closures observed by that stream.

Use `--samples N` (1–240) to keep one subscription open and return its Nth
snapshot, or `--watch` for continuous snapshots. Filters combine with AND.
`--client` matches source name or address, `--address` either endpoint,
`--site` a destination host, and `--network`, `--rule` and `--chain` their
respective fields. IP literals compare as addresses, including bracketed IPv6
endpoints. `--id` is exact. `--search` accepts a case-insensitive regular
expression and falls back to literal text for an invalid pattern. Sort by
`host`, `type`, `rule`, `chains`, `downloadRate`, `uploadRate`, `download`,
`upload` or `started`. Equal values sort by connection ID.

`rules.list` reads effective runtime rules. To edit one saved native rule,
read `rules.configured --id PROFILE` for the indexed array and its revision.
Create accepts an insertion index or appends. Update and delete require
the zero-based index. Every mutation requires the exact revision and saves
through the panel's native profile validator. The default `--apply save`
stages the change. Explicitly choose `reload` or `restart` to apply it when
the engine supports that operation. Re-read on a revision conflict.

```sh
boxctl panel rules configured --id mihomo:office
printf '%s\n' '{"rule":"DOMAIN,example.org,DIRECT"}' |
  boxctl panel rules create --id mihomo:office --index 0 --revision "$REV" --body-file -
boxctl panel rules configured --id sing-box:office
printf '%s\n' '{"rule":{"domain":["example.org"],"action":"route","outbound":"direct"}}' |
  boxctl panel rules update --id sing-box:office --index 0 --revision "$REV" --body-file -
boxctl panel rules delete --id sing-box:office --index 0 --revision "$NEW_REV" --confirm
```

Mihomo rules are YAML strings, sing-box rules are JSON objects in
`route.rules`. The client re-encodes the edited document. For shared or
inherited YAML rule sequences use the raw config editor. Managed Mihomo
rule lists have lowercase immutable names and format `text`. They use
separate revisioned CRUD actions. `fake-ip.*` has its own revision.

### Earlier panel versions

On single-engine managers without an engine catalog, `engines.list` derives
inventory from authenticated core capabilities. The client can check and install
a legacy Mihomo update through `/core/update` after discovering the route and
confirming the core identity. An ambiguous failed install is never replayed.

When the scoped profile editor is unavailable, `profiles.config` and
`rules.configured` can read an active Mihomo document after verifying its
profile identity. Profile edits require a profile-specific write endpoint.
On older managers two profiles can have the same content revision, and the
active target can switch during a request. To deliberately save whichever
configuration is active, use `config.get` and `config.save` with its revision.
Omitted and whitespace-only apply modes are sent as `save`; unknown modes are
rejected before writing.

## Per-action parity matrix

Inventory sources are the shell, pages and panels in `frontend/src`, their
request bodies, and the handlers in `internal/web`. Each ID below is both
a command following `boxctl panel` and a selectable action in `boxctl tui`.
Each route is relative to `/api/v1` except the two browser handoffs.
Requirements appear in bold. **body** takes a JSON object; **confirm** is
the CLI flag or the TUI's action-ID confirmation. Capability errors come from
the connected manager. See [TUI controls](tui.md).

| User action | CLI / TUI action ID | Panel operation | Inputs | JSON result |
| --- | --- | --- | --- | --- |
| Show core health, resources, active profile, pending changes and guard state | `status.get` | `GET /status` | — | Status snapshot with active profile, uptimes, warnings and resources |
| List current manager and core warnings | `status.warnings` | `GET /status` | — | Notice array |
| Run manager health checks | `diagnostics.doctor` | `GET /diagnostics/doctor` | — | Overall health and named checks |
| Inspect firewall and capture state | `diagnostics.firewall` | `GET /diagnostics/firewall` | — | Overall health and individual firewall checks |
| Show the running core | `core.get` | `GET /core` | — | Core health |
| Inspect available pages, features and actions | `core.capabilities` | `GET /core/capabilities` | — | Pages, features and permitted actions |
| Reload the running core configuration | `core.reload` | `POST /core/reload` | **confirm** | Acceptance flag |
| Start the proxy service | `service.start` | `POST /service/start` | — | Action and acceptance flag |
| Stop the proxy service | `service.stop` | `POST /service/stop` | **confirm** | Action and acceptance flag |
| Restart the proxy service | `service.restart` | `POST /service/restart` | **confirm** | Action and acceptance flag |
| Remove boxctl firewall state | `firewall.cleanup` | `POST /firewall/cleanup` | **confirm** | Cleanup flag |
| Inspect live traffic, mode, groups and providers | `dashboard.get` | `GET /core/dashboard` | watch | Dashboard snapshot |
| Select the routing mode | `dashboard.mode` | `PUT /core/dashboard/mode` | **body** | Selected mode |
| Show connection counts, byte totals, memory and sample time | `connections.summary` | `GET /core/connections/stream` | samples, watch | Counts, download/upload totals, available memory usage and capture time |
| Show active connections with details and filters | `connections.current` | `GET /core/connections/stream` | id, client, address, site, network, rule, chain, search, sort, order, samples, watch | Filtered connection rows with state |
| Show active and recently closed connections | `connections.all` | `GET /core/connections/stream` | id, client, address, site, network, rule, chain, search, sort, order, samples, watch | Filtered connection rows with state |
| Show recently observed closed connections | `connections.closed` | `GET /core/connections/stream` | id, client, address, site, network, rule, chain, search, sort, order, samples, watch | Filtered connection rows with state |
| Close one core connection | `connections.close` | `DELETE /core/connections/{id}` | **id**, **confirm** | null |
| Close all connections owned by the active core | `connections.close-all` | `DELETE /core/connections` | **confirm** | null |
| Close core connections, flush router conntrack and retire offloaded flows | `connections.reset-router` | `POST /router/connections/reset` | **confirm** | Status plus core, conntrack and offload outcomes |
| List groups, selections and options | `groups.list` | `GET /core/proxies` | group, type, search | Group array with selections and options |
| Inspect a single named group | `groups.get` | `GET /core/proxies` | **group** | One group with selection and options |
| Select a proxy in a group | `groups.select` | `PUT /core/proxies` | **body** | Selected group and proxy |
| List individual proxies with group, selection and delay | `proxies.list` | `GET /core/proxies` | group, name, provider, type, search | Option rows with group and selection flag |
| Inspect an individual proxy across groups | `proxies.get` | `GET /core/proxies` | **name**, group, provider | Option rows with group and selection flag |
| Test an individual proxy latency | `proxies.delay` | `POST /core/proxies/delay` | **body** | Proxy, provider and latency in milliseconds |
| Test options in one group or all matching groups | `groups.delay` | `POST /core/proxies/delay` | group, type, search | Ordered per-item results or errors |
| Inspect proxy or rule providers | `providers.list` | `GET /core/providers/{kind}` | **kind**, search | Provider summaries |
| Refresh one provider | `providers.update` | `PUT /core/providers/{kind}/{name}` | **kind**, **name** | Kind, name and update flag |
| Refresh each matching provider | `providers.update-all` | `PUT /core/providers/{kind}/{name}` | **kind**, search | Ordered per-item results or errors |
| Inspect effective runtime rules | `rules.list` | `GET /core/rules` | type, action, search | Effective runtime rule array |
| Read saved profile rules with revision and zero-based indices | `rules.configured` | `GET /profiles/{id}/config` | **id** | Format, revision and ordered native rules |
| Insert a native rule at index or append | `rules.create` | `PUT /profiles/{id}/config` | **id**, **revision**, index, apply, **body** | Saved revision, apply mode and reload/applied flags |
| Replace the indexed profile rule | `rules.update` | `PUT /profiles/{id}/config` | **id**, **revision**, **index**, apply, **body** | Saved revision, apply mode and reload/applied flags |
| Remove the indexed profile rule | `rules.delete` | `PUT /profiles/{id}/config` | **id**, **revision**, **index**, apply, **confirm** | Saved revision, apply mode and reload/applied flags |
| Inspect rule conversion status and errors | `rules.converted` | `GET /converted-rules` | — | Conversion status array |
| List local rule lists | `rule-lists.list` | `GET /rule-lists` | engine | Local rule-list summaries |
| Read a rule list and revision | `rule-lists.get` | `GET /rule-lists/{id}` | **id** | Rule list, content, binding and revision |
| Create a rule list | `rule-lists.create` | `POST /rule-lists` | **body** | Rule list, content, binding and revision |
| Save revised plain-text rule-list content | `rule-lists.update` | `PUT /rule-lists/{id}` | **id**, **revision**, **body** | Rule list, content, binding and revision |
| Delete the specified revision | `rule-lists.delete` | `DELETE /rule-lists/{id}` | **id**, **revision**, **confirm** | null |
| Add the list as a provider in configuration | `rule-lists.attach` | `POST /rule-lists/{id}/config` | **id** | Rule list, content, binding and revision |
| Read manual and generated capture ranges and warnings | `fake-ip.get` | `GET /fake-ip-whitelist` | — | Capture ranges, manual content, revision and warnings |
| Save manual capture ranges | `fake-ip.update` | `PUT /fake-ip-whitelist` | **revision**, **body** | Capture ranges, manual content, revision and warnings |
| Regenerate captured address ranges | `fake-ip.regenerate` | `POST /fake-ip-whitelist/regenerate` | **revision** | Capture ranges, manual content, revision and warnings |
| List profiles and pending revisions | `profiles.list` | `GET /profiles` | engine | Profile metadata array |
| Read profile metadata | `profiles.get` | `GET /profiles/{id}` | **id** | Profile metadata and activation/source state |
| Import a remote or inline engine profile | `profiles.create` | `POST /profiles` | **body** | Profile metadata and activation/source state |
| Edit profile, refresh interval, or source settings | `profiles.update` | `PATCH /profiles/{id}` | **id**, **body** | Profile metadata and activation/source state |
| Activate the profile and approve its required restart | `profiles.activate` | `POST /profiles/{id}/activate` | **id**, **confirm** | Profile metadata and activation/source state |
| Refresh a remote profile | `profiles.refresh` | `POST /profiles/{id}/refresh` | **id** | Profile metadata and activation/source state |
| Detach the profile source | `profiles.detach` | `POST /profiles/{id}/source/detach` | **id**, **confirm** | Profile metadata and activation/source state |
| Delete a profile | `profiles.delete` | `DELETE /profiles/{id}` | **id**, **confirm** | null |
| Read the active legacy configuration | `config.get` | `GET /config` | — | Format, content, revision and pending state |
| Validate active config and inspect diagnostics | `config.validate` | `POST /config/validate` | **body** | Validity and diagnostic messages |
| Save, reload or restart with validated config | `config.save` | `PUT /config` | **body** | Saved revision, apply mode and reload/applied flags |
| Read the profile editor document | `profiles.config` | `GET /profiles/{id}/config` | **id** | Format, content, revision and pending state |
| Validate the profile and report diagnostics | `profiles.validate` | `POST /profiles/{id}/config/validate` | **id**, **body** | Validity and diagnostic messages |
| Save, reload or restart with profile config | `profiles.save` | `PUT /profiles/{id}/config` | **id**, **body** | Saved revision, apply mode and reload/applied flags |
| List subscriptions | `subscriptions.list` | `GET /proxy-subscriptions` | engine | Subscription summaries |
| Read subscription metadata | `subscriptions.get` | `GET /proxy-subscriptions/{id}` | **id** | Subscription metadata and source state |
| Add subscription URL or share links | `subscriptions.create` | `POST /proxy-subscriptions` | **body** | Subscription metadata and source state |
| Edit source, headers, interval or enabled state | `subscriptions.update` | `PATCH /proxy-subscriptions/{id}` | **id**, **body** | Subscription metadata and source state |
| Refresh one subscription | `subscriptions.refresh` | `POST /proxy-subscriptions/{id}/refresh` | **id** | Subscription metadata and source state |
| Delete one subscription | `subscriptions.delete` | `DELETE /proxy-subscriptions/{id}` | **id**, **confirm** | null |
| Read settings and rescan available interfaces | `settings.get` | `GET /settings` | — | Settings with available modes and interfaces |
| Patch routing, DNS, UI, update or maintenance settings | `settings.update` | `PUT /settings` | **body** | Settings with available modes and interfaces |
| Read log export | `otel.get` | `GET /settings/otel` | — | [OTLP settings](otel.md), revision and counters |
| Save log export | `otel.update` | `PUT /settings/otel` | **body**, **confirm** | Apply settings and optional write-only token |
| Read exporter settings | `metrics.get` | `GET /settings/metrics` | — | [Metrics configuration](metrics.md) and revision |
| Save exporter settings | `metrics.update` | `PUT /settings/metrics` | **body**, **confirm** | Saved settings and one-time token on enable or rotation |
| Inspect saved UCI options and pending restart | `management.get` | `GET /settings/management` | — | Saved UCI values, revision and restart requirement |
| Save the full management settings document and revision | `management.update` | `PUT /settings/management` | **body** | Saved UCI values, revision and restart requirement |
| Apply the saved management revision and restart | `management.apply` | `POST /settings/management/apply` | **body**, **confirm** | Restart acceptance |
| List installed engines and capabilities | `engines.list` | `GET /engines` | — | Engine inventory with installed/selected/running state |
| Check for an engine release | `engines.check` | `GET /engines/{engine}/update` | **engine** | Installed/latest version and availability |
| Install or update an engine | `engines.install` | `POST /engines/{engine}/update` | **engine**, **confirm** | Engine update result |
| Inspect update jobs or check for a release | `manager.status` | `GET /manager/update` | checkUpdates | Release status and queued job |
| Queue a manager update with explicit restart policy | `manager.update` | `POST /manager/update` | **body**, **confirm** | Queued update job |
| Inspect external dashboard availability or check for update | `external.status` | `GET /external-dashboard` | checkUpdates | Installation, availability and update details |
| Install the external dashboard | `external.install` | `POST /external-dashboard/install` | — | External dashboard installation result |
| Update the external dashboard | `external.update` | `POST /external-dashboard/update` | — | External dashboard installation result |
| Obtain the authorized dashboard link | `external.open` | `GET /external-dashboard/open` | — | Same-origin browser URL and controller path |
| Read or follow core log entries | `logs.core` | `GET /core/logs` | limit, level, component, search, watch | Log array, or one entry per watched event |
| Read or follow system log entries | `logs.system` | `GET /logs/system` | limit, level, component, search, watch | Log array, or one entry per watched event |
| Export a backup with selected components | `backups.export` | `GET /backups/export` | includeAdminPassword, includeProviderCaches, includeDashboardUI, output file | Archive as base64 or saved file path and size |
| Restore a binary backup; sessions may expire | `backups.import` | `POST /backups/import` | filename, **binary input**, **confirm** | Restore, restart, session revocation and warnings |
| Inspect passkeys and registration availability | `passkeys.list` | `GET /settings/passkeys` | — | Registered credentials, availability, RP ID and limit |
| Remove a passkey with fresh password verification | `passkeys.delete` | `DELETE /settings/passkeys` | **id** from list or protected **body**, **confirm** | null |
| Open the panel login page for an origin-bound passkey ceremony | `auth.passkey` | `BROWSER /login` | — | Browser URL for the origin-bound ceremony |
| Open panel settings to register a passkey with the browser authenticator | `passkeys.register` | `BROWSER /settings?section=passkeys` | — | Browser URL for the origin-bound ceremony |
| Inspect the authenticated identity and expiry | `auth.session` | `GET /auth/session` | — | Identity and expiry |
| End the current panel session | `auth.logout` | `POST /auth/logout` | — | Signed-out state |
| Check first-run administrator setup | `setup.status` | `GET /setup` | — | Administrator setup requirement |
| Initialize the first administrator with the provisioned password | `setup.initialize` | `POST /setup` | credential file or protected body, **confirm** | Administrator setup requirement |

### Panel controls sharing an action

| Panel control | Terminal operation |
| --- | --- |
| Password sign-in, session expiry, sign out | The CLI logs in on entry. `auth.session` shows identity/expiry and hides CSRF. `auth.logout` clears the cookie for the current client. |
| Select engine/profile in Configuration; open active profile from Status | Read `engines.list` / `profiles.list --engine ENGINE`, then use `profiles.config --id ID`. |
| Import inline, file or remote profile; change interval, automatic refresh or source; detach | `profiles.create` accepts native content or a source URL. `profiles.update` accepts the panel patch fields. `profiles.refresh` and `profiles.detach` are separate actions. |
| Edit, discard, validate, save only, save and reload, save and restart | Edit the request in a local file or TUI form. Cancel to discard, run `profiles.validate` for diagnostics, then `profiles.save` with the returned revision and `apply` of `save`, `reload` or `restart`. |
| Rule-list edit helpers, reload after conflict, add to config | Enter prefix and content in the body, read latest with `rule-lists.get`, save via `rule-lists.update`; `rule-lists.attach` links the source into config. |
| Update generated Fake-IP ranges; inspect validation warnings | `fake-ip.get` returns the CIDRs, revision, applicability and warnings. Separate update and regenerate operations require that revision. |
| Add URL or share links, change custom request headers, enable/disable, edit refresh interval | Use `subscriptions.create` / `subscriptions.update` with `sourceUrl` or `shareLinks`, `headers`, `enabled`, `updateIntervalHours` or `updateIntervalAuto`. |
| Expand/collapse group, inspect members, search/type filter, test visible or one group, select one member | `groups.list/get`, `proxies.list/get`, `groups.delay` and `groups.select`. An individual result includes the group and whether that option is selected. Group tests deduplicate provider/name pairs. |
| Change RULE/GLOBAL/DIRECT mode | `dashboard.mode` accepts `{"mode":"rule"}`, `global` or `direct`. |
| Show proxy/rule providers, refresh one or refresh all eligible providers, inspect failures | `providers.list/update/update-all` take `--kind proxy|rule`. Bulk refresh includes HTTP providers and reports each result. |
| Search runtime rules, filter type/action, inspect converted rule status | `rules.list --search PATTERN --type TYPE --action OUTBOUND` and `rules.converted`. |
| Select all/active/closed tab, source device, search/regex, sort, expand row | `connections.all/current/closed` with named filters, sort and full row details; `--id` selects a row. |
| View or pause live traffic, core logs or system logs; filter level/component; clear, refresh, export | Run `dashboard.get`, `logs.core` or `logs.system` with `--watch`. Stop/restart the watch or use terminal scrollback. Redirect JSON stdout to save, or use the TSV recipe below. |
| View health, pending changes, update indicator, warnings, firewall guard, diagnostics | `status.get`, `status.warnings`, `manager.status`, `diagnostics.doctor` and `diagnostics.firewall`. |
| General, routing, DNS, interface discovery, capture exclusions and automatic maintenance | `settings.get` rescans interfaces. `settings.update` accepts the typed panel patch. Use omitted keys to preserve other settings. |
| Save management access options, inspect pending state, apply and restart | Read `management.get`. Submit the complete intended management config and saved revision with `management.update`; apply the returned revision with `management.apply`. |
| Backup includes admin password record, provider caches or dashboard UI | The three optional export flags accept `true` or `false`. All default to false. Import accepts the original archive. |
| External dashboard enable/disable, check releases, install/update, launch | Set `externalDashboardEnabled` through `settings.update`; `external.status --checkUpdates true`, `external.install/update/open`. Open the returned URL in a browser signed into the same origin. |
| Manager check, queue update, approve full restart, reload after handoff | `manager.status --checkUpdates true`; `manager.update` with `allowFullRestart`; re-read `manager.status` for job state. |
| Engine check and install/update | `engines.check/install --engine mihomo|sing-box`. Inspect selected/running/installed independently with `engines.list`. |
| Change saved language/theme, browser-local display toggles, keyboard/navigation, clear view, copy or discard | Persist server preferences via `settings.update`. Browser sidebar toggles and text-editor/scroll state belong to that browser. Terminal navigation, filters, scrollback and request review are described in [TUI controls](tui.md). |

The Settings form sends JSON patch fields. Use an array for interface, network
and port lists, a number for MTU/interval, and a JSON boolean for toggles.
The form and the server apply engine-specific validation.

| Settings controls | Fields for `settings.update` |
| --- | --- |
| Language, theme, log level and update channel | `language`, `theme`, `logLevel`, `updateChannel` |
| Boot, automatic updates, restart protection, external dashboard | `startOnBoot`, `autoUpdate`, `coreRestartGuard`, `externalDashboardEnabled` |
| Operating and capture mode, DNS, interface mode | `operatingMode`, `captureMode`, `dnsMode`, `interfaceMode` |
| Auto-detect WAN/LAN, include/exclude interfaces, intercept router output | `autoDetectWAN`, `autoDetectLAN`, `includedInterfaces`, `excludedInterfaces`, `interceptRouterOutput` |
| TUN configuration and protocol blocks | `tunStack`, `tunAddress`, `tunMTU`, `rejectQUIC`, `blockDoT` |
| Network and port exceptions | `reservedNetworks`, `bypassSources`, `bypassTCPPorts`, `bypassUDPPorts`, `proxyOnlyTCPPorts`, `proxyOnlyUDPPorts` |
| Fake-IP capture, external providers, temporary rules and device ID | `autoFakeIPWhitelist`, `autoFakeIPIncludeExternalIPProviders`, `useTmpfsRules`, `enableHWID` |
| Periodic proxy-address and Fake-IP refresh | `autoRefreshProxyIPs`, `autoRefreshFakeIP`, `maintenanceIntervalMinutes` |

Export the panel log columns as TSV using jq:

```sh
boxctl panel logs system --component gateway |
  jq -r '(["time","level","component","message"], (.[] | [.time,.level,(.component // ""),.message])) | @tsv' > gateway.tsv
```

## Verification

Build the frontend as above before running Go tests. The client tests exercise
the production HTTP authentication/CSRF middleware and filesystem-backed
profile and rule-list services. The command test can run the exact native
binary installed on the Mac against a private HTTPS fixture:

```sh
BOXCTL_TEST_BINARY="$PWD/bin/boxctl" go test -count=1 -run '^TestPanelProcess$' -v ./cmd/boxctl
go test -count=1 ./internal/panelclient ./internal/cli
```

The process test checks login, rule-list create/delete, stale-revision
rejection, missing confirmation, wrong password, private file permissions,
stdout/stderr separation and process exit codes. Separate client tests cover
group selection, filtered first and successive connection snapshots, profile rule
CRUD for both engines and partial router-reset results.
