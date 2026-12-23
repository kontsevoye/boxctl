# Security policy

## Reporting

Please report vulnerabilities privately through GitHub Security Advisories.
Do not include real profile URLs, controller secrets, passwords, WireGuard
keys, router backups, or unredacted configuration files in a public issue.

## Security boundaries

- The daemon runs as root on OpenWrt because it owns nftables, policy routing,
  dnsmasq integration, and the supervised core process.
- The management API is not intended for WAN exposure. Bind it to a trusted LAN
  address or loopback and use HTTPS when the network is not fully trusted. The
  packaged default is plaintext HTTP and its session cookie is not `Secure`;
  credentials, raw configuration, and backups are then visible to an on-path
  LAN attacker.
- First-run administrator setup validates both the browser origin and request
  host. Literal IP hosts, `localhost`, and the listener address are accepted;
  deployments behind additional DNS names must explicitly list hostnames in
  `BOXCTL_ALLOWED_HOSTS`. A TLS-terminating reverse proxy should instead set an
  exact `BOXCTL_PUBLIC_ORIGIN` and preserve the original `Host` header.
- Passkey login requires authenticator user verification and checks the exact
  effective origin and RP domain. Challenges are single-use, held in bounded
  memory, and expire after five minutes. Registration additionally requires an
  authenticated session, CSRF, and password confirmation bound to that session
  and the current password record. Deletion requires a fresh password check.
  Only public credential records are stored; private keys stay with the
  authenticator. Passkeys use the same session cookies as password login.
- Profile and backup files contain credentials. New files are mode `0600`, and
  backup/session directories are mode `0700`.
- Ordinary profile DTOs, errors, and mutation results never return the Mihomo
  controller secret or subscription URL. The authenticated raw editor and
  backup export intentionally can return secret-bearing state.
- Core updates require an official GitHub release-asset SHA-256 digest, a size
  match, a valid Linux/AArch64 ELF, native core validation, and an atomic swap
  retaining the previous binary.
- Manager self-updates run in a CLI process or an independent web-update worker
  and require OpenWrt. GitHub updates accept
  only canonical boxctl CalVer releases and digest-attested Linux/AArch64
  assets; offline files require an explicit or companion SHA-256. The manager
  binary and its embedded, fingerprinted OpenWrt service files are atomically
  replaced per file. Integration paths are restricted to boxctl-owned names;
  symlink targets and parents are rejected. Compatibility and installed-file
  checks select manager-only activation or a confirmed full core restart.
  Failed installation or verification restores the retained previous binary
  and its paired integration snapshot. Existing UCI configuration and manager
  configuration/state are preserved.
- Restore rejects absolute paths, traversal, links, duplicate entries,
  oversized payloads, and files outside the documented state allow-list.
- The optional Zashboard integration is disabled by default and is enabled
  through the authenticated, CSRF-protected web Settings API. The persisted
  switch takes effect without a restart. Disabling it blocks dashboard files
  and controller requests and cancels existing proxied streams. Its
  downloaded JavaScript is served from the authenticated boxctl origin and can
  therefore act with administrator authority; a release digest proves asset
  integrity, not source trust or reproducibility.

## Backup boundary

Portable backups always include the portable parts of `.boxctl`, `cache.db`,
`config.yaml`, `configs`, `local-rules`, and `subscriptions` when present.
Administrator password, downloaded `proxy-providers`/`rule-providers`, and the
external `ui` dashboard are separate opt-in export groups. They exclude core
binaries, nested backups, runtime/import/lock/DNS transaction state, process
ownership and manager-handoff records, session secrets, and passkey records.
Restore preserves the current administrator password when the archive does
not contain one and always preserves the destination's local passkeys.
Archives containing passkey records are rejected.

Production limits are 10,000 files, 32 MiB per file, 128 MiB expanded data,
and 32 MiB for the compressed archive or upload. When selective routing was
running, import stops it before the atomic state swap and starts it again after
the restore lock is released; a previously stopped core remains stopped. A
successful restore replaces the complete in-memory and persisted session
signing-key set and clears the importing browser cookie, invalidating every
existing browser session without requiring a daemon restart.

OpenWrt gateway capture protection defaults to `enforce`. The independent
firewall table keeps classified TCP/UDP from forwarding directly when the
core or manager stops. A selective IPv4 pool permits unrelated IPv6 traffic.
Broad capture blocks eligible IPv6 that the gateway cannot tunnel. Local
router input remains available. The separate optional panel restart blackhole
blocks protected LAN DNS and routed external TCP/UDP for both IP families.
The block has no timer. It survives manager failure until verified recovery,
explicit disablement or emergency removal.

The authenticated, CSRF-protected firewall cleanup removes capture and policy
routes, restores DNS, stops the core and releases the restart blackhole. Gateway protection persists until
explicitly disabled and applied. Only the separately confirmed Connections
reset flushes router-wide conntrack/NAT and attempts to close core sessions.
See [capture protection and recovery](docs/core-downtime-guard.md) for the
packet boundary, boot and upgrade behavior, offload limits and API results.
