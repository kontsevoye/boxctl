# boxctl

`boxctl` is a transparent-routing manager for current OpenWrt releases. It
starts and supervises a proxy core, generates its configuration, and manages
only the `nftables`, policy-routing, and DNS state owned by boxctl.

Profiles and managed engine artifacts carry an explicit engine identity.
Mihomo remains the established core; sing-box support targets the reviewed
`>=1.14.0,<1.15.0` compatibility window without changing ownership of the
OpenWrt dataplane.

![boxctl status dashboard in dark mode](docs/images/dashboard-dark.png)

*Status overview in dark mode, shown with demo data.*

<details>
<summary><strong>▶ Watch boxctl in action — 30-second product tour</strong></summary>

<!-- boxctl-demo:player:start -->

https://github.com/user-attachments/assets/16067fd2-7005-46ac-bfd4-5599731d8737

<!-- boxctl-demo:player:end -->

**[Watch / download the full video with sound (1080p, 60 fps)](docs/demo/boxctl-demo.mp4)**

Actual boxctl interface with demo data. English · 30 seconds.
[Video source and regeneration instructions](docs/demo/README.md).

</details>

## Remote management

Use `boxctl panel` for unattended JSON commands, `boxctl tui` for the interactive terminal panel and `boxctl mcp stdio` for an MCP client. On OpenWrt, run `boxctl tui` from your root SSH session to connect to the running manager through its private Unix socket. For remote clients, use the panel account over HTTPS. On a Mac, you can also run the installed OpenWrt binary over a host-key-verified SSH connection.

Provision the panel administrator password once in an owner-only file and configure the panel origin. The clients can then authenticate unattended. A fresh installation can claim its first administrator through the CLI or the explicit MCP setup mode. Registering a WebAuthn passkey requires the authenticator ceremony.

- [macOS setup and command-by-command action matrix](docs/cli-parity.md)
- [Interactive terminal controls](docs/tui.md)
- [MCP tools, credentials and SSH client configuration](docs/mcp.md)
- [Connection history sampling and retention](docs/connection-history.md)

## Features

- built-in English and Russian web interface with password and passkey authentication;
- engine-aware start, stop, restart, health, and capability contracts;
- TPROXY, hybrid, TUN, mixed, and mixed2 capture modes;
- validated engine-native Mihomo YAML and sing-box JSON profiles;
- remote profiles for both engines, plus Mihomo proxy subscriptions and
  rule/proxy providers;
- verified engine updates with size, SHA-256, Linux/AArch64 ELF, static-link,
  upstream version, and build-tag checks where applicable;
- verified boxctl self-updates from GitHub Releases or an offline local file,
  with an atomic swap, procd restart check, and automatic rollback;
- export and restore of portable boxctl state;
- persistent gateway protection for classified TCP/UDP through core downtime, with independent core-only close and confirmed router-wide connection reset actions;
- optional [OTLP/HTTP log export](docs/otel.md) alongside local logs and stdout
- optional [Prometheus exporter](docs/metrics.md) with background proxy checks and per-client traffic breakdowns
- separate traffic, connection, CPU, and memory metrics for boxctl and the
  active proxy core.

Planned improvements, including local device aliases, are tracked in
[the roadmap](docs/roadmap.md).

boxctl targets OpenWrt systems using `firewall4`, `procd`, `nftables`, and
`ip-full`. The installer does not import another routing manager's state. A
fresh installation creates an isolated `/opt/boxctl` root; rerunning the
installer upgrades that installation while preserving its state.
`kmod-inet-diag` supports process-aware sing-box rules. The APK also depends on
`kmod-nf-conntrack-netlink` for the confirmed router-wide conntrack reset.
Bundle installations need this kernel module for the reset action.

**Settings → Panel → Gateway capture protection** defaults to **Enforce**,
including upgrades whose UCI file has no `capture_guard` entry. Classified
traffic stays protected during restarts, switches, recovery and core downtime.
Normal firewall cleanup restores DNS and removes active capture. The
independent guard keeps enforcing the saved classification. The optional
**Blackhole during restart** setting blocks LAN DNS and external TCP/UDP
on selected manual panel restarts and requires disabled flow offload.
If both replacement and rollback fail, the block remains until a verified
Start or explicit release. Stop and manager restarts preserve it.

For ordinary forwarding while the core is stopped, save **Off** in the capture
protection setting and apply the service restart. Local recovery commands,
offload support, migration precautions and the scope of each Connections
action are in the [traffic guard contract](docs/core-downtime-guard.md).

Endpoint bypass refresh excludes synthetic fake-IP addresses from DNS answers
and persisted caches, including configured custom pools. This keeps provider
hosts such as `raw.githubusercontent.com` reachable through transparent capture
when the system resolver already points at the running proxy core.

The selected profile is the only persisted engine selector. Profile names may
be reused across engines because identity is the pair `engine:name`; the UI
filters profiles and managed resources by that identity. Existing untagged
profiles and resources migrate as Mihomo. Switching a running selection always
requires confirmation and performs target preflight before stopping the live
generation. Runtime, gateway, metadata, and applied revision are committed as
one rollback-capable transition; a durable journal reconciles an interrupted
switch against the exact adopted runtime revision on the next start.

sing-box does not expose Mihomo's proxy-provider or rule-provider management
semantics. boxctl therefore keeps proxy subscriptions, local rule-list surgery,
and fake-IP list generation explicitly Mihomo-only instead of presenting
operations that cannot affect a sing-box runtime. Native
sing-box `outbounds` and `route.rule_set` remain editable in its JSON profile;
the integrated proxies, rules, connections, traffic, and log pages use its
loopback Clash API adapter. The optional Zashboard proxy follows the running
engine and is available for both Mihomo and sing-box, but sing-box dashboard
panels that depend on providers, hot reload, or mutable routing mode remain
unsupported. Remote sing-box profile refreshes are staged as pending changes
and never restart the core in the background.

The Settings page offers `system`, `gvisor`, `mixed`, and Mihomo-only `mips`
TUN stacks. [`mips` requires Mihomo v1.19.31 or newer](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.31).
The default remains `system`. An explicitly saved stack overrides the native
profile's `tun.stack` in the private runtime copy; without a saved setting,
the profile's stack is preserved. This applies to TUN, mixed, and mixed2 modes.
The capture compatibility version is incremented for this precedence change;
upgrading from the earlier contract requires a full core/dataplane restart.
Changes to the selected stack and changes entering a TUN mode are validated
against the installed Mihomo before saving or stopping the running core.
Before the core/profile is installed, settings can be saved and native
validation happens on the next start. sing-box
rejects `mips` and offers its three supported stacks instead.

Settings also offers optional **Block DoT** (off by default). With gateway mode
and DNS upstream/redirect enabled, it drops LAN IPv4 TCP/UDP traffic to port 853
before transparent interception. Interface exclusions and source bypasses are
preserved; destination capture lists and port exceptions do not disable this
DNS policy. Router-originated traffic is unaffected. Saving restarts a running
core, or applies the setting on its next start. This does not block DoH on 443.

The Connections page virtualizes desktop rows and mobile cards, including
expanded details. Filtering and sorting still operate on the full data set;
the count shows matching connections out of the selected tab's total. Live
updates preserve the visible connection, and panel search finds offscreen
connections. The browser's built-in Find searches only mounted rows.

Connections enrich private LAN source addresses from OpenWrt/Entware host and
lease data (`/etc/hosts`, `/opt/etc/hosts`, `/tmp/hosts/*`, and
`/tmp/dhcp.leases`). Missing private addresses receive a bounded, cached PTR
lookup through WAN resolver files such as
`/tmp/resolv.conf.d/resolv.conf.auto`; loopback and addresses owned by the
boxctl host are skipped to avoid querying the managed local DNS path. The raw
source IP remains present in the API and UI alongside the resolved name.

OpenWrt DNS `upstream` mode requires the native sing-box profile to define an
independent `dns.servers` chain. Implicit or explicit `local`/`resolved`
resolution is rejected because dnsmasq itself is pointed at sing-box in this
mode and would form a resolver loop. The default/final server must provide
general recursive resolution; scoped or synthetic `hosts`, `mdns`, `fakeip`,
or MagicDNS-only servers may be used only as auxiliary rule targets. For
example, a literal upstream uses
`{"dns":{"servers":[{"type":"udp","tag":"upstream","server":"1.1.1.1"}],"final":"upstream"}}`.
After applying the dnsmasq/firewall settings, boxctl sends a fresh TXT query
under `.invalid` to the core's DNS listener. A matching `NXDOMAIN` or
`NOERROR` response passes readiness. An upstream can resolve ordinary domains
and still refuse TXT queries or block the reserved suffix by policy. If the
core returns `REFUSED` or `SERVFAIL`, readiness fails and activation rolls
back. A resolver that serves `.invalid` locally can return `NXDOMAIN`
without forwarding the probe.

### Mihomo DNS recovery

The monitor checks readiness every two seconds. The controller and DNS
share a two-second deadline, with at most one second for the UDP TXT probe.
After three consecutive readiness failures, if the last check found Mihomo
running with a responsive controller and failed DNS, boxctl restores DNS,
removes capture and stops the core. Existing capture protection still applies.

During `recovering`, boxctl retries the last applied runtime and gateway plan
after delays of 5, 30 and 120 seconds, on the next available monitor tick.
Stop cancels recovery. Each attempt must pass readiness before and after
activation. Five minutes of healthy checks reset the retry budget.
If retries run out, status shows `failed` and a reason. Check the resolver
and use Start to retry manually. An uncertain cleanup or unresolved restart
guard blocks automatic startup.

### Remote rule-set conversion

Prefix a remote rule-set's native `url` with `convert:` in the panel's profile
editor. boxctl preserves this source profile and replaces the URL only in the
prepared runtime with a registered loopback HTTP resource. No public proxy
service, additional daemon, or UCI setting is required.

For a sing-box profile:

```json
{
  "type": "remote",
  "format": "binary",
  "tag": "example-rules",
  "url": "convert:https://example.org/rules.mrs",
  "update_interval": "24h"
}
```

For a Mihomo profile, inside `rule-providers`:

```yaml
example-rules:
  type: http
  url: convert:https://example.org/rules.srs
  interval: 86400
```

The examples use placeholder hosts; substitute the publisher's real rule-set
URL. Prefer the publisher's native target artifact when one exists: it needs
no conversion. The converter recognizes the contents, not the URL suffix.
For ambiguous text, use `convert:domain:https://…`, `convert:ipcidr:https://…`,
or `convert:classical:https://…`.

| Source | sing-box output | Mihomo output |
| --- | --- | --- |
| sing-box source JSON/JSONC or binary SRS | SRS | MRS for pure domain or destination-IP sets; otherwise classical text |
| Mihomo YAML/text (`domain`, `ipcidr`, `classical`) or MRS | SRS | MRS for pure domain or destination-IP sets; otherwise classical text |
| Plain domain or IPv4/IPv6/CIDR lists | SRS | MRS |

Binary encoding and decoding use the installed native core executables; install
both cores through Settings for bidirectional binary conversion. MRS supports
only `domain` and `ipcidr`, so mixed sets, keywords, regexes and compound rules
use native Mihomo `classical` text. The selection is based on the converted
predicates, not the declared source format. See the upstream
[Mihomo provider formats](https://wiki.metacubex.one/config/rule-providers/)
and [sing-box headless rules](https://sing-box.sagernet.org/configuration/rule-set/headless-rule/).

Recognizing every container format does not make every predicate portable.
Cross-engine conversion preserves domain boundaries, IPv4/IPv6 CIDRs, source
addresses, ports/ranges, TCP/UDP, supported process fields and AND/OR/NOT
grouping. Regexes must belong to the common ASCII subset; case handling is
explicit. Mihomo's case-insensitive process-name rules and byte-based process
wildcards have no supported sing-box equivalent. Engine-specific predicates, GeoIP/GeoSite database references,
`no-resolve`, incompatible regex constructs and unknown fields produce an
error instead of being omitted. Compiled AdGuard SRS cannot be decompiled
losslessly by the native sing-box command and is rejected. For JSON/SRS to
SRS, supported sing-box-only headless fields are retained. Empty sets and inputs
over 32 MiB are rejected. Currently each converted sing-box set needs a single
string tag.

**Updates and failures.** The core keeps ownership of its native update
interval and supported provider refresh API. Each request to the local URL
checks the upstream with ETag/Last-Modified, converts changed content, then
atomically publishes it. There is no second update scheduler. Unchanged
content reuses the compiled artifact; the core receives its own output ETag.
If download or conversion fails, the endpoint returns an error and retains
the last good artifact, so the core keeps its previous rules. The cache also
seeds core startup. A provider's output format/behavior is fixed for a running
configuration: a change requiring MRS → classical returns an explicit error
until the profile is prepared/applied again, creating a new URL. The old
registration remains available for rollback.

Cache and stable listener identity live under
`<root>/.boxctl/rule-converter`, with private permissions. Each registration
keeps its current and previous artifact; registrations for old profiles are
retained. Cache identity includes source options and the installed codec
binaries. The HTTP listener binds only to `127.0.0.1`, uses opaque registered
paths, and accepts neither arbitrary URL parameters nor browser-originated
requests. The port is internal and independent of the panel's LAN/TLS listener.

**Download routing.** Source headers and an explicit download proxy/detour
are retained; proxy-group selection is performed by the running native core
through an authenticated loopback bridge. The local artifact itself is always
fetched directly. On a first start with a proxy detour, provide a valid local
seed in sing-box `initial_path` or Mihomo provider `path`: the new core cannot
download its own bootstrap rules before it is running. Existing valid cache
also satisfies this requirement. There is no silent fallback from proxy to
DIRECT. HTTP/1.1 and HTTP/2 with the Go client are supported; unsupported custom
TLS, resolver and transport options fail validation rather than being ignored.

**Panel status.** Rules → Converted rule sets shows only registrations in the
active runtime, their last source check/conversion, output format and failure.
“Refresh status” reads this information; it does not force a core update.
“File ready” means conversion succeeded, not that the core has applied it.
Mihomo's native provider refresh remains available in the Providers tab;
sing-box updates these remote sets on its configured interval.

Native codec and traffic/update tests are enabled with installed core binaries:

```sh
BOXCTL_TEST_SING_BOX=/absolute/path/to/sing-box \
BOXCTL_TEST_MIHOMO=/absolute/path/to/mihomo \
go test -v ./internal/ruleconvert ./internal/engine \
  -run 'TestNativeCodecs|TestNativeConvertedRuleRefresh'
```

On macOS, cross-compile these packages with `CGO_ENABLED=0 GOOS=linux
GOARCH=arm64 go test -c`, transfer the test executables into the OpenWrt VM,
and run them there with the same environment variables and `-test.run`.
These tests exercise both cores, scheduled refresh, real blocked/allowed
traffic, proxy-group download bridges, MRS/classical selection, converter
restart and last-good behavior on upstream failure. The standard VM suite
below remains the check for OpenWrt lifecycle and capture integration.

## Requirements

The reproducible development environment is provided by Nix. Enter it before
running build or test commands:

```sh
nix develop
```

The frontend uses Node.js and npm, while the manager is written in Go. The Nix
development shell supplies both toolchains and the utilities required by the
OpenWrt integration test.

## Build and test

Run the standard local checks (the QEMU integration test is separate):

```sh
npm --prefix frontend ci
make check
```

Frontend dependency installation is explicit: `make check` uses the locked
packages already present under `frontend/node_modules` and does not run
`npm install` or `npm ci` for you. Go may still populate an empty module or
toolchain cache.

Build a Linux/AArch64 binary and a portable OpenWrt bundle with explicit build
metadata:

```sh
make bundle-openwrt-arm64 \
  VERSION=dev \
  COMMIT="$(git rev-parse --short HEAD)" \
  DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

The binary is written to `dist/boxctl-linux-arm64`; the bundle is written to
`dist/boxctl-openwrt-linux-arm64.tar.gz`.

### OpenWrt integration test

The integration suite installs one boxctl instance with Mihomo and sing-box in
a clean OpenWrt VM. It checks engine-tagged profile selection, live
Mihomo-to-sing-box-to-Mihomo cutover, exact process/listener identity, the
`procd` lifecycle, repeated Mihomo API hot reload and subsequent adoption
without replacing the core process, real `nftables` and policy-routing rules,
TPROXY traffic through both engines, a direct neighbouring Mihomo flow,
LAN DoT TCP/UDP blocking with source bypass and router-output controls,
Mihomo `mips` TUN traffic, and shutdown cleanup. Supply Mihomo v1.19.31 or newer
and a supported sing-box 1.14.x Linux ARM64 build compatible with OpenWrt musl:

```sh
nix develop --command tests/integration/run.sh \
  --manager dist/boxctl-linux-arm64 \
  --mihomo /path/to/mihomo-linux-arm64 \
  --sing-box /path/to/sing-box-linux-arm64
```

The test downloads the pinned OpenWrt 25.12.5 image from the official mirror
and verifies its SHA-256 checksum. The VM receives a separate network interface
only while installing packages; that interface is removed in the guest and
disabled through QEMU QMP before the test payload is transferred.

### Release parity tests

The parity suite compares a separately verified official release manager
with the current manager under the same Mihomo binary and hermetic OpenWrt
scenario. Before running it, verify the release asset against the checksum
published with that release. Both manager artifacts must then be supplied with
their expected SHA-256 digest, version, and full commit; these values pin the
exact inputs during the run but do not independently establish GitHub
provenance:

```sh
nix develop --command tests/integration/parity-mihomo-run.sh \
  --release-manager /path/to/release/boxctl-linux-arm64 \
  --release-sha256 RELEASE_SHA256 \
  --release-version RELEASE_VERSION \
  --release-commit RELEASE_COMMIT \
  --current-manager /path/to/current/boxctl-linux-arm64 \
  --current-sha256 CURRENT_SHA256 \
  --current-version CURRENT_VERSION \
  --current-commit CURRENT_COMMIT \
  --mihomo /path/to/mihomo-linux-arm64 \
  --output /path/to/new/mihomo-result
```

The command runs two clean VMs and requires their normalized observable
contracts to be byte-identical. The contract covers fake-IP and ordinary DNS,
captured data transfer, local and remote rule providers, local and remote proxy
providers, reserved-address bypass, rejection, listeners, nftables ownership,
and policy routing. Only the concrete fake-IP allocation is normalized.

After that comparison passes, run the current manager with sing-box and bind
the semantic comparison to the complete Mihomo result directory:

```sh
nix develop --command tests/integration/parity-singbox-run.sh \
  --manager /path/to/current/boxctl-linux-arm64 \
  --manager-sha256 CURRENT_SHA256 \
  --manager-version CURRENT_VERSION \
  --manager-commit CURRENT_COMMIT \
  --sing-box /path/to/sing-box-linux-arm64 \
  --mihomo-result /path/to/mihomo-result \
  --output /path/to/new/singbox-result
```

This second comparison uses identical network stimuli and checks semantic
invariants rather than requiring engine-specific JSON to match byte for byte.
Mihomo's native dynamic proxy-provider is intentionally recorded as an engine
difference: the sing-box scenario verifies the supported equivalents, an
inline selector for the local proxy and an HTTPS remote profile for the remote
proxy. Each result directory retains manifests, exact input hashes, version
evidence, controller snapshots, packet-policy evidence, and the generated
contract or cross-engine matrix for audit.

## Deploy to OpenWrt

Build and deploy over SSH:

```sh
./scripts/deploy-openwrt.sh --target root@router.lan
```

The deployment script builds the Linux/AArch64 binary and bundle locally,
verifies the bundle checksum after upload, installs required OpenWrt packages,
and exposes the web interface on port `9091`. Its default build version is the
current Git revision (plus a timestamp for a dirty tree), so repeated local
builds cannot be mistaken for the same `dev` binary. When a compatible boxctl
installation is already running and its OpenWrt integration files are current,
deployment uses the local binary as an offline self-update and re-executes only
the manager; the active core, connections, DNS, nftables, and policy routing stay
in place. Otherwise it falls back to the transactional installer. On a fresh
installation, the selected core remains stopped until an administrator reviews the
configuration and selects **Start**.

Run `./scripts/deploy-openwrt.sh --help` for SSH, version, and dry-run options.

For a manual installation, unpack the bundle and run its installer:

```sh
mkdir boxctl-bundle
tar -xzf boxctl-openwrt-linux-arm64.tar.gz -C boxctl-bundle
cd boxctl-bundle
./install.sh ./boxctl-linux-arm64
```

The web interface is intended for a trusted LAN or loopback. Configure HTTPS
explicitly before exposing it to an untrusted network. See
[SECURITY.md](SECURITY.md) for the security model and deployment guidance.

The unauthenticated first-run setup accepts literal IP hosts, `localhost`, and
the address to which boxctl is bound. If the setup page is reached through an
additional DNS name, add it to the comma-separated `BOXCTL_ALLOWED_HOSTS`
environment variable. For a TLS-terminating reverse proxy, set the exact
external origin in `BOXCTL_PUBLIC_ORIGIN` and preserve the original `Host`
header; its hostname is allowed automatically and HTTPS also enables Secure
session cookies. These checks prevent a DNS-rebinding page from claiming a
fresh instance.

The packaged OpenWrt service persists the corresponding settings in UCI. For
example:

```sh
uci set boxctl.main.public_origin='https://router.example'
uci set boxctl.main.allowed_hosts='router.home'
# For TLS served directly by boxctl, set both absolute paths instead:
# uci set boxctl.main.tls_certificate='/etc/ssl/boxctl.crt'
# uci set boxctl.main.tls_key='/etc/ssl/private/boxctl.key'
uci commit boxctl
service boxctl restart
```

The same four options are available in **Settings → Panel**. The panel reads
their current values from UCI, validates origins/host names and matching TLS
certificate/key files, and commits changes to `boxctl.main`. Existing unrelated
options are retained. A stale browser revision or external pending UCI changes
blocks saving until the values are reloaded and external changes are finished.

**Save** persists the configuration without restarting anything. The page shows
whether saved values differ from the running process. **Apply and restart**
confirms and schedules a full service/core restart in an independent procd
worker, then reconnects or offers the configured public address. TLS fields are
file paths on the router; certificate and private-key contents are never sent
to the browser. These settings are not duplicated in the manager's JSON state.

The authenticated API uses `GET/PUT /api/v1/settings/management` and
`POST /api/v1/settings/management/apply`; writes and apply requests require the
revision returned by GET. Both mutations also require the session CSRF token.

### Passkeys

**Settings → Passkeys** lists registered passkeys, their names, registration
addresses, and last-used times. Adding or deleting a passkey requires the
current administrator password, including when signed in with a passkey.
Changes apply immediately without a service restart.

**Sign in with a passkey**, below the password sign-in button, signs in without
asking for the administrator password. The authenticator must verify the user
(for example, with a fingerprint, face recognition, or its PIN). The password
remains available as a fallback.

Passkeys require an HTTPS domain name; `http://localhost` works for local
development. IP-address URLs and ordinary HTTP LAN URLs cannot use passkeys.
Use **Settings → Panel** to configure the existing HTTPS/public-origin options.
Passkeys are scoped to the domain used to register them; after moving to a
new domain, sign in with the password and register a passkey there.

The panel stores public credential records in `.boxctl/passkeys.v1.json` with
mode `0600`; private keys remain with the authenticator or passkey provider.
Passkeys survive service restarts and normal password changes. Application
backups exclude these records, and restore preserves the destination's local
passkeys. An archive cannot register or reinstate a passkey. On a fresh
installation, register passkeys again after administrator setup.

### Optional external dashboard

Zashboard is not bundled with boxctl and its integration is disabled by
default. Open **Settings → External Zashboard** to enable or disable it, install
it, check for updates, update it, and open the installed dashboard. The switch
is saved immediately and requires no service or core restart. Disabling it
blocks dashboard files and the controller proxy and closes existing proxied
streams; installed files are retained and can still be updated while disabled.
No environment variable or UCI option is required. When installing, boxctl downloads
`dist-no-fonts.zip` from a tagged
`Zephyruso/zashboard` GitHub Release, requires GitHub's size and SHA-256 digest,
checks archive paths and extraction limits, and publishes it atomically. The
digest verifies the downloaded release asset; it is not a reproducible-build
or source-code audit. Zashboard is third-party browser code with access to the
proxied API of the running Clash-compatible core, so review its upstream source
and license before enabling it. Controller credentials remain server-side and
are added only to requests proxied by boxctl.

## Known limitations

- Official binaries are Linux/AArch64; the native APK is built specifically
  for OpenWrt 25.12 mediatek/filogic. Other firewall4-based OpenWrt targets may
  work with a compatible build, but are not release targets.
- Gateway and capture management are IPv4-only. IPv6 traffic is not routed
  through the managed capture plan.
- The management UI uses plain HTTP by default and must remain on a trusted LAN
  or loopback unless HTTPS is configured explicitly.
- Engine binaries are installed separately and must be validated before traffic
  can be captured. Managed sing-box artifacts are intentionally restricted to
  upstream-compatible 1.14.x static ARM64-musl archives.
- In DNS `upstream` mode, sing-box profiles must carry a non-system recursive
  DNS transport; profiles without explicit `dns.servers` can instead use
  `redirect` or `disabled` mode when the native resolver design requires it.
- Zashboard can use sing-box's Clash API for proxies, selectors, delay tests,
  rules, connections, traffic, and logs. Provider management, hot reload, and
  mutable routing mode are not advertised for sing-box because its API does not
  implement the corresponding Mihomo behavior.

## CLI

```text
boxctl serve [--root PATH] [--listen ADDRESS] [--start-stopped]
boxctl setpass
boxctl config validate [--engine mihomo|sing-box] [--file PATH]
boxctl engine install sing-box --file /tmp/sing-box-1.14.0-linux-arm64-musl.tar.gz [--sha256 HEX] [--root PATH]
boxctl fw start|update|diagnose|stop|guard-off|guard-restore|guard-release
boxctl doctor [--root PATH] [--json]
boxctl self-update check [--repo OWNER/REPO] [--root PATH]
boxctl self-update install [--repo OWNER/REPO] [--no-restart|--full-restart] [--root PATH]
boxctl self-update install --file /tmp/boxctl-linux-arm64 [--sha256 HEX] [--no-restart|--full-restart]
boxctl self-update rollback [--no-restart|--full-restart] [--root PATH]
boxctl cleanup
boxctl version
```

## Self-update and releases

The **boxctl update** section in web **Settings** shows the running and latest stable
versions, checks GitHub on demand, and installs an available update. The version
indicator in the sidebar also opens Settings. Compatible updates preserve the
active core; incompatible updates require a separate confirmation in the GUI
before interrupting connections.

The authenticated, CSRF-protected `POST /api/v1/manager/update` accepts only
`{"allowFullRestart":false}` (or `true` after confirmation) and returns `202`
with a job ID. `GET /api/v1/manager/update` reports cached release information
and the durable job; `?checkUpdates=true` refreshes discovery. A one-shot
`boxctl-update` procd service performs the verified install independently of the
web process, including restart verification and rollback. Closing the browser
does not cancel it. Its private `.boxctl/manager-update-job.json` survives manager
restarts; an interrupted worker is reported as failed and never retried
automatically after boot. Detailed failures are also visible in the GUI system
log. Web installation is available for release builds at `/opt/boxctl`.

`boxctl self-update install` discovers the latest stable release in
`kontsevoye/boxctl`. The selected release must use a canonical
`vYYYY.MM.N` tag and contain a raw `boxctl-linux-arm64-YYYY.MM.N` asset with
GitHub SHA-256 digest
metadata. The candidate is size-bounded, checked as a Linux/AArch64 ELF,
queried with `version --json` and `integration --json`, and required to report
the release version and a valid embedded integration manifest.

The binary is staged beside `/opt/boxctl/bin/boxctl`, atomically swapped into
place, and retained as `boxctl.prev`. Each binary includes the OpenWrt init
script, hotplug hooks, APK protection and sysupgrade retention files, and UCI
defaults from the same source files used by the bundle and APK. Its
`openWrtIntegrationVersion` is a SHA-256 fingerprint of their paths, contents,
permissions, and preservation policy; it changes automatically with the files.

The updater compares this fingerprint, the settings schema and capture-injector
versions, and the actual installed integration files. When all match, the default
activation re-executes only the manager/web image in place: the exact active-core process is
verified and adopted by the new manager while active connections, nftables,
policy routing, and DNS stay in place. Changed, missing, or locally modified
integration files, an unknown integration version, or a compatibility change require an
interactive confirmation because it restarts the active core and interrupts active
connections. `--full-restart` forces that path and acts as non-interactive
approval; `--no-restart` installs the binary and integration without activating
them. Mutating self-update operations require the standard `/opt/boxctl` root.

Owned integration files are atomically replaced and retired hooks are removed.
Existing `/etc/config/boxctl` contents and permissions are preserved; defaults
are installed only when it is absent. Configuration and state under `/opt/boxctl`
are not replaced. Private integration snapshots are paired with the exact binary
SHA-256. Failed file installation, activation, or integration verification restores
the previous binary and files; a manual rollback also restores the matching
integration while retaining current UCI settings.

Older self-updaters only replace the binary. Install the first release with
integration-aware updates through the full OpenWrt bundle/deployment path;
subsequent UI and offline self-updates carry all integration files themselves.
Alternatively, invoke the new verified binary's `self-update install --file`
command from a temporary directory with `--full-restart`; its updater can migrate
an installed legacy binary and its service files in the same transaction.
The explicit CLI install command can also repair stale integration files when
the binary already has the requested release version.

For an offline update, copy the raw binary and its generated `.sha256` file to
the router:

```sh
boxctl self-update install --file /tmp/boxctl-linux-arm64-2025.01.15
```

The updater reads `FILE.sha256` automatically. An explicit 64-character digest
may instead be provided with `--sha256`. Local files without either checksum
are rejected. `boxctl self-update rollback` restores the one retained previous
binary and its saved integration files. Rollbacks lacking a matching integration
snapshot are rejected before mutation; use a full bundle for legacy releases.

## sing-box engine artifacts

The managed sing-box installer accepts the official
`sing-box-VERSION-linux-arm64-musl.tar.gz` archive for stable 1.14.x releases.
It rejects the generic arm64 build because that artifact uses a glibc dynamic
loader, and it does not install the upstream OpenWrt package because that
package brings a separate init service and configuration owner. Archives are
size- and SHA-256-bounded and may contain only their canonical top-level
directory plus regular `sing-box` and `LICENSE` files. The candidate must be a
static Linux/AArch64 ELF, report the exact archive version, and include
`with_musl`, `with_clash_api`, and `with_gvisor` build tags.

Verified versions are published under
`/opt/boxctl/engines/sing-box/versions/VERSION/`. An atomic `current.json`
registry retains the immediately previous version for pointer rollback. A
local `--file` installation requires an explicit checksum or a bounded regular
`FILE.sha256` companion and is recorded as custom with automatic updates
disabled. Validation executes the staged binary only for its `version` output;
an operator-supplied checksum detects replacement or corruption but does not
make an untrusted custom binary trustworthy.

OpenWrt sysupgrade persistence retains the entire `/opt/boxctl` tree. Capacity
planning must therefore include the current and previous approximately 86 MB
sing-box binaries, temporary staging space, and the resulting sysupgrade
archive; engine binaries remain excluded from boxctl application backups.
Backup schema 2 includes both `config.yaml` and `config.json`, engine-native
profiles, and portable registries, while recording required engine
version/digest metadata separately. Restore still reads schema 1 archives and
checks any exact managed-engine requirement before replacing current state;
runtime, process, transition, lock, and controller-secret state is never
restored.

sing-box is a separate upstream program and is not bundled with boxctl. Its
downloaded `LICENSE` is retained beside each installed binary together with
the upstream URL, release tag, archive and binary digests, build tags, and a
no-affiliation marker. sing-box 1.14 is distributed upstream under
GPL-3.0-or-later with additional upstream terms; see the
[upstream license](https://github.com/SagerNet/sing-box/blob/v1.14.0/LICENSE).
Installing or redistributing sing-box does not change boxctl's own MIT license.

Every push to `master` runs the checks, builds the release artifacts once, and
then creates a tag-backed GitHub Release. The workflow finds the highest
`vYYYY.MM.N` tag for the current UTC month and increments its monthly release
number (`v2025.01.15` becomes `v2025.01.16`). The release title is the tag
itself, and its notes list every commit since the previous CalVer release with
links to the commits and the full comparison. A rerun for an already tagged
commit performs the checks without rebuilding or republishing release assets.
Each new release contains:

- the raw static Linux/AArch64 binary and SHA-256 file;
- a portable OpenWrt bundle and SHA-256 file;
- the native OpenWrt 25.12 mediatek/filogic APK and SHA-256 file;
- `LICENSE` for binary recipients.

## Project origin

boxctl is an independent implementation, not a modification or a complete
rewrite of SSClash-Go. During early development, the separately licensed
SSClash-Go v6.2.1 distribution was used as an external reference for public
documentation, observable configuration and state contracts, and migration
compatibility. No SSClash-Go source code or executable is included, linked, or
redistributed by the current repository or its releases. SSClash-Go remains
copyrighted by its respective owner and governed by its own license; boxctl
does not claim full feature parity with it.

## Repository layout

- `cmd/boxctl` contains the command-line entry point.
- `internal/app` coordinates configuration, lifecycle, updates, and status.
- `internal/platform/openwrt` owns OpenWrt networking integration.
- `frontend` contains the React web interface and its tests.
- `packaging/openwrt` contains the package filesystem and install scripts.
- `tests/integration` contains the QEMU-based OpenWrt integration suite.

## License

This project is distributed under the terms in [LICENSE](LICENSE).
