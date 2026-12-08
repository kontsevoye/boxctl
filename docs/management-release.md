# Remote management and traffic protection

The integration baseline is `0d3a8483c7b9091a75947b2fc12e517024581be4`. Track names below identify independently reviewed changes. Record the tested revision, findings, disposition and verification before accepting each change.

| Track | Deliverable | Dependencies | Last verified state |
| --- | --- | --- | --- |
| Diagnostics API | Fixed read-only doctor and firewall checks | Shared by CLI, TUI and MCP | Accepted at `a48bf46`, full `make check` passed |
| History | Continuously observed recent closures in `docs/connection-history.md` | Running engine generation and lifecycle | Accepted at `1689e07`, integrated as `b186d53`. First-client filtering, reconnect and applied-revision tracking verified |
| CLI | Authenticated client, command inventory and action matrix in `docs/cli-parity.md` | Panel API, router reset contract | 91 actions. Independent verification accepted the input, legacy API, filtering and sorting fixes at `64d87dd`, then headless credentials at `134625d` and unambiguous reset results at `ae72a86` |
| TUI | Interactive Bubble Tea views and actions in `docs/tui.md` | CLI action catalogue and client | Accepted at `86c07f5` after 40- and 100-column PTY checks. Explicit confirmation and partial or ambiguous component results verified |
| Gateway | Lifecycle protection, Connections reset, test evidence in `docs/core-downtime-guard.md` | Existing gateway ownership, fw4 and package lifecycle | Accepted at `b9d2c2f` after independent OpenWrt tests of continuous sends, fail-closed transitions, service replies and real legacy migration |
| MCP | Shipped stdio entry point, schemas, tool inventory in `docs/mcp.md` | CLI client and router reset contract | Accepted at `857f2c4`, including headless credentials and complete or ambiguous router reset reports. Scoped integration commit `9b9987b` |
| Runtime audit | Sanitized observations and any reproducible fixes in `docs/runtime-audit.md` | Read-only access to retained logs | Readiness fix accepted at `0400d12`; isolated DNS fixtures accepted at `0a8bcd2` and integrated as `94f4649` |

## CLI and TUI acceptance

Inventory each actual user action in the frontend and map it to its command, input, output and TUI control. Record any platform-specific interaction explicitly. Verify each supported mutation against persisted or observed state. For unattended commands verify stdout parses as JSON, failures produce meaningful stderr and exit status, and inputs work without a terminal. Agent access must use supported authentication with credential handling documented.

| Panel surface | Actions to account for |
| --- | --- |
| Status and diagnostics | Health, version, uptime, warnings, engine capabilities, firewall and diagnostic results |
| Connections | Current, historical and combined views, client/address/domain filters, details, close one, close all core connections, separate router-wide reset |
| Proxies and dashboard | Group and individual proxy status, select group member, latency and mode |
| Routing | Inspect effective rules, create/edit/delete configured rules, ordered application and engine-specific capabilities |
| Profiles and configuration | List, inspect, create, update, activate, remove, refresh, detach, validate, save and apply |
| Subscriptions and rule lists | Add, inspect, edit, enable/disable, refresh, remove, regenerate and apply where supported |
| Administration | Settings including OpenWrt UCI, saved/active state, backups, logs, service lifecycle, updates, dashboard and authentication operations |

A first-time client must be able to filter an earlier observed closure, even when nobody had a dashboard or agent session open. Retain up to 500 closures in memory and separate engine generations. Document sampling and retention limits. Verify unattended Mac client access against a separate router instance.

## Gateway acceptance

Trace all callers of teardown/activation, crash handling, restart, reload, core switch, failed activation, rollback and OpenWrt service actions. Record actual protection boundaries, including flow offload, policy exceptions and local management. The prior optional restart guard only covered a subset of these transitions. Protection must survive failed recovery for traffic that requires interception.

In an isolated OpenWrt network, establish synthetic flows before transitions, initiate flows during the gap and retry after recovery. Observe at the direct egress and at the intended path for TCP and UDP over IPv4 and IPv6. Check established/offloaded flows for persistent bypass. Exercise both engines. Confirm router management remains reachable. Report supported and unverified hardware paths.

Keep the existing core close operation. The distinct authenticated router reset uses `POST /api/v1/router/connections/reset` with explicit confirmation. Report core-close and namespace conntrack results separately, including partial failure. Verify the manual reset with continuously transmitting established streams. Measure direct egress after the acknowledged reset with loose TCP tracking, native IPv6 without NAT and software flow offload. Report whether a pre-existing unintended bypass stops and what permits a new connection. Describe actual effects on NAT, existing sockets, offloaded flows and reconnects. Verify UI, CLI and MCP against the same contract, using only the isolated network.

## MCP acceptance

Use the shipped command over stdio with a remote authenticated panel client. Enumerate typed tool schemas. Exercise the protocol with an independent client, verify effects of reads and writes, authentication/CSRF failures and destructive confirmation. Verify status, diagnostics, configs, rules, groups, connection scopes and both reset operations. Verify initial setup and password re-verification for passkey removal using protected host credentials. Document the authenticator interaction for registering a passkey. Tools may invoke only their documented management operations.

## Runtime audit acceptance

Record versions, active engine, uptimes, event window and available rotations. Classify manager/core faults separately from external network or provider failures. Reproduce a confirmed source fault with a synthetic regression test before accepting a fix. Previously successful diagnostics and a symptom that resolved on its own do not establish its cause. Only aggregate findings and synthetic fixtures belong in this repository.

## Integration and release acceptance

1. Assign an independent review to every completed worker diff. Resolve or document each finding and recheck fixes against the final diff.
2. Verify integrated CLI/TUI/MCP entry points, authorization, Go and frontend checks, script and lint checks, browser preview and isolated OpenWrt packet tests. Inspect staged release material for private information.
3. Push the accepted master commit by fast-forward. Monitor the push workflow through publication. Verify remote master and the release tag against the tested SHA, then download and hash the raw arm64 binary, bundle and APK against their published SHA-256 files.

## Verification log

- The baseline release binary matched the published SHA-256 `aa86cb90d7c878b49d84c8f7bb5f50fa4e7e810d47af867223a23781d4c1b27b`. The unmodified integration suite passed in OpenWrt 25.12.5 with Mihomo 1.19.34 and sing-box 1.14.8, including traffic, hot reload, core switches, manager crash recovery and cleanup.
- Diagnostics review identified generation mixing, lock cancellation and false failures for converted rule sets. The follow-up review identified resolver access during offline validation and a missing outbound check. Regression tests exercise writer contention during readiness, cancellation, offline provider validation and private-error suppression. The final review accepted `a48bf46` after race-enabled tests.
- A native Mac CLI queried status on a separate OpenWrt 25.12.5 VM through an SSH tunnel with host-key verification. The Mac MCP process negotiated stdio, read status, created a synthetic rule list, read it back and deleted it. Each process logged in using the panel password file. The panel was the baseline release for this compatibility run.
- Connection history review covered EventSource recovery from 503/429, retirement after an applied reload whose supervisor record could not be saved, and saved-versus-running revision status. The independent recheck verified the first CLI and MCP queries on both engine adapters and all five revision tracking outcomes under the Go race detector.
- In a disposable combined build, macOS also ran an SDK-independent MCP client through host-key-verified SSH directly to the installed ARM64 executable. It negotiated stdio, read status, created a synthetic rule list, verified its contents and deleted it.
- Credential review verified first provisioning, rejection of duplicate setup, fresh password verification before deleting the chosen passkey and rejection of missing confirmation. Native CLI and MCP checks used the actual credential store. Missing files and invalid inputs were checked for password and pathname disclosure.
- After introducing the non-allocating DNS check, the isolated upstream initially returned REFUSED for TXT under `.invalid`. The fixtures now serve that suffix locally. All 14 tested phases received the expected NXDOMAIN through the selected core, including both parity scenarios.
- The terminal and MCP acceptance suites require a single confirmed reset call. A missing, conflicting or duplicated component stays visible as unconfirmed and causes an unsuccessful result. The terminal checks cover narrow and wide layouts. The MCP checks retain the exact ambiguous report as text.
- Gateway review pinned the old capture policy through rollback, reconciled changes to ingress and egress interfaces, and checked both directions after conntrack reassociation. Tests kept protected IPv4 and IPv6 TCP/UDP senders active. Direct origin counters stayed unchanged after reset, and intentional DIRECT controls kept delivering. Router-originated flows, established administration, fresh administration and LAN DNS/NTP were checked separately.
- The OpenWrt upgrade fixture ran a previous released manager and init script. Adoption preserved the running core while replacing older owned firewall rules. A failed upgrade restored the previous dataplane. An unverifiable rollback kept the guard installed. The independent reviewer also verified the boot fragment before the manager started. The packet measurements cover software flow offload in QEMU.
- The combined candidate `7b8dbc8` passed `make check`, module tidiness, `go test -mod=readonly -race -count=1 ./...`, an ARM64 build and the complete isolated OpenWrt suite with the previous release as the upgrade source. The direct origins received zero further protected bytes after the confirmed reset.
