# Remote management and traffic protection

The integration baseline is `0d3a8483c7b9091a75947b2fc12e517024581be4`. Track names below identify independently reviewed changes. Record the tested revision, findings, disposition and verification before accepting each change.

| Track | Deliverable | Dependencies | Last verified state |
| --- | --- | --- | --- |
| CLI | Authenticated client, command inventory and action matrix in `docs/cli-parity.md` | Panel API, router reset contract | Implementation assigned |
| TUI | Interactive Bubble Tea views and actions in `docs/tui.md` | CLI action catalogue and client | Implementation assigned |
| Gateway | Lifecycle protection, Connections reset, test evidence in `docs/core-downtime-guard.md` | Existing gateway ownership, fw4 and package lifecycle | Implementation assigned |
| MCP | Shipped stdio entry point, schemas, tool inventory in `docs/mcp.md` | CLI client and router reset contract | Implementation assigned |
| Runtime audit | Sanitized observations and any reproducible fixes in `docs/runtime-audit.md` | Read-only access to retained logs | Investigation assigned |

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

## Gateway acceptance

Trace all callers of teardown/activation, crash handling, restart, reload, core switch, failed activation, rollback and OpenWrt service actions. Record actual protection boundaries, including flow offload, policy exceptions and local management. The prior optional restart guard only covered a subset of these transitions. Protection must survive failed recovery for traffic that requires interception.

In an isolated OpenWrt network, establish synthetic flows before transitions, initiate flows during the gap and retry after recovery. Observe at the direct egress and at the intended path for TCP and UDP over IPv4 and IPv6. Check established/offloaded flows for persistent bypass. Exercise both engines. Confirm router management remains reachable. Report supported and unverified hardware paths.

Keep the existing core close operation. The distinct authenticated router reset uses `POST /api/v1/router/connections/reset` with explicit confirmation. Report core-close and namespace conntrack results separately, including partial failure. Describe actual effects on NAT, existing sockets, offloaded flows and reconnects. Verify UI, CLI and MCP against the same contract, using only the isolated network.

## MCP acceptance

Use the shipped command over stdio with a remote authenticated panel client. Enumerate typed tool schemas. Exercise the protocol with an independent client, verify effects of reads and writes, authentication/CSRF failures and destructive confirmation. Verify status, diagnostics, configs, rules, groups, connection scopes and both reset operations. Tools may invoke only their documented management operations.

## Runtime audit acceptance

Record versions, active engine, uptimes, event window and available rotations. Classify manager/core faults separately from external network or provider failures. Reproduce a confirmed source fault with a synthetic regression test before accepting a fix. Previously successful diagnostics and a symptom that resolved on its own do not establish its cause. Only aggregate findings and synthetic fixtures belong in this repository.

## Integration and release acceptance

1. Assign an independent review to every completed worker diff. Resolve or document each finding and recheck fixes against the final diff.
2. Verify integrated CLI/TUI/MCP entry points, authorization, Go and frontend checks, script and lint checks, browser preview and isolated OpenWrt packet tests. Inspect staged release material for private information.
3. Push the accepted master commit by fast-forward. Monitor the push workflow through publication. Verify remote master and the release tag against the tested SHA, then download and hash the raw arm64 binary, bundle and APK against their published SHA-256 files.
