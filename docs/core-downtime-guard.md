# OpenWrt gateway capture protection

**Settings → Panel → Gateway capture protection** defaults to **Enforce** on new and existing installations. The UCI option is `boxctl.main.capture_guard`. A missing value selects `enforce`. Save a change, then apply the service restart in Settings. The panel compares the saved UCI value with the value passed to the manager by procd. The applied capture plan is a derived firewall artifact. If guard installation or retirement fails, Settings reports the failure and offers a retry. The management API returns `captureGuardApplyPending:true` and `restartRequired:true`.

## What happens to packets

An independent `inet boxctl_capture_guard` table checks forwarding at priority −11, ahead of fw4's established-connection accept and flow admission. A packet already captured by TPROXY or redirect is locally delivered. A TUN generation permits forwarding into its configured tunnel. A classified TCP or UDP packet that would instead take an ordinary forwarding route is dropped, including packets from established connections. The reply-direction chain checks the opposite interfaces, addresses and ports so a reply cannot enroll a protected connection in fw4's fast path.

| Classification | Gateway behavior |
| --- | --- |
| IPv4 selective capture | Protect the configured destination CIDRs, including the fake-IP pool. Keep destinations outside the pool on their normal path. |
| Broad capture | Protect eligible IPv4 and IPv6 TCP/UDP. The current managed gateway has IPv4 capture routes. Eligible IPv6 therefore drops if it would otherwise forward directly. |
| IPv6 with a selective IPv4 pool | Allow ordinary IPv6 forwarding. Explicit port policies such as LAN DoT blocking and DNS redirect apply before destination selection. |
| Known exemptions | Honor ingress selection, source bypasses, proxy endpoint CIDRs, bypass ports, proxy-only ports, loop/external marks, and the plan's reserved-network policy. Core-level domain rules can require capture before the core selects DIRECT. |
| Router management | The guard has no input hook. Local administration and DHCP remain available. LAN-local forwarding between explicitly included interfaces stays available. |
| Router-originated traffic | An output guard applies only to plans that enable output interception. It exempts local delivery, recognized TCP server responses, capture-loop marks, bypass UIDs/ports and endpoint addresses. A router-initiated TCP or UDP socket remains subject to capture if the first packet tracked after a reset came from its peer. Toward identified LAN interfaces, DNS responses from the router DNS port and NTP server responses from UDP 123 remain DIRECT. Boxctl checks the DNS response bit or the NTP server mode. Other UDP services that need to reply to captured destinations can use the configured UDP bypass ports. A router-local relay outside output interception follows the router's own policy. |

In exclude mode, an excluded interface or a discovered LAN boundary identifies the client side. Source, destination and port exemptions then use the same direction as capture. If neither endpoint identifies the boundary, either end could be the client. A packet passes the guard only when both possible classifications permit it. On an unclassified link a one-sided exemption can therefore require explicit interface configuration to keep traffic DIRECT.

For connections opened by the router, including engine update requests, OUTPUT can still report the original WAN interface after a capture mark changes the route. The guard checks the actual egress of marked packets at POSTROUTING. A TPROXY mark must leave via loopback and a TUN mark via the configured tunnel. If the policy route disappears, the guard drops marked packets heading out over the WAN. Unmarked traffic remains subject to the OUTPUT policy.

When output interception is active, boxctl observes locally generated TCP SYN+ACKs and remembers both socket endpoints independently of conntrack. Packets from a recognized server tuple use boxctl's existing external packet-mark bypass on unmarked packets. An outgoing client SYN clears a reused tuple. The bounded, idle-expiring sets live in `inet boxctl_capture_replies` across guard changes and fw4 reloads. The boot fragment provides the same handling until the manager starts. At installation the observer seeds existing TCP connections whose local address, listener port and UID match a listening service. An unmatched pre-existing socket or an entry that exceeds the 24-hour idle timeout may require reconnection when its peer is a captured destination.

The guard does not change application socket state. ICMP reachability alone cannot demonstrate that TCP or UDP is protected.

## Lifecycle and offload

On the first requested Start without a previous plan, boxctl derives a conservative policy from gateway settings while it prepares the profile. Destination bypass CIDRs cannot exempt an address until preparation establishes whether a selective pool overrides them. Router input and classification-independent exemptions remain available if preparation fails. A fresh, start-stopped installation has no active capture intent yet. Subsequent startups recover the saved classification before stale capture cleanup. The bundle installer uses the candidate binary's `fw guard-restore` before stopping an older running manager with a published active gateway generation. The updated procd stop hook also stages that legacy plan before signalling the old manager during a full self-update. For an APK or external upgrade that runs the old stop hook before installing the new files, use a matching staged candidate to run `fw guard-restore` while the old gateway still runs if cutover protection is required. If a bundle upgrade fails, the installer verifies the recovered legacy gateway before releasing an introduced guard. If the gateway cannot be verified it keeps the guard and prints the candidate recovery command and backup path. Once the previous release has removed its generation, the new binary cannot reconstruct that earlier interval.

A failed target restores the published gateway plan alongside its previous core runtime, even when newly saved settings differ. Hotplug updates only the topology of the active generation. During a restart or switch, the old and prepared policies can coexist. Each can deny a direct path. The lifecycle narrows protection to the new generation after post-activation readiness and the selection commit. Hot reload requires an unchanged capture contract. A failed start, failed rollback, crash, manager shutdown, procd reload, explicit Stop or firewall cleanup can remove the core, capture routes and DNS changes while the guard continues to protect the last applicable classification. A stopped service therefore can still enforce capture protection.

The private plan snapshot lives in `.boxctl/capture-guard.json`. A root-owned, generated fw4 fragment in `/etc/nftables.d/88-boxctl-capture-guard.nft` restores the policy with the firewall at boot. The independent live table survives normal fw4 restarts. Boxctl serializes changes with its host-wide gateway lock and checks ownership before modifying the live table or replacing the fragment.

When the plan changes with a live fw4 flowtable, boxctl first installs the guard and then asks fw4 to regenerate its firewall. It checks that the old flowtable handle has gone and restores the active core's fw4 TUN exceptions. This retires cached forwarding paths while leaving unrelated conntrack and NAT mappings in place. Custom runtime rules in the regenerated fw4 table have the usual OpenWrt reload lifetime. A foreign nft flowtable prevents verified activation. Driver-specific acceleration outside nftables, an administrator flushing the whole ruleset, and arbitrary external edits to owned objects are outside the guarantee. QEMU can exercise software offload. Physical hardware and vendor accelerator behavior require separate evidence.

## Recovery

To allow ordinary forwarding again, select **Off**, save and apply the service restart. To do the same from a local console, first check whether anyone has pending changes to the boxctl UCI package. Resolve those before committing.

```sh
uci changes boxctl
uci set boxctl.main.capture_guard='off'
uci commit boxctl
/etc/init.d/boxctl restart
```

A procd restart can start the core. To leave only management running, use **Stop** in the panel after the restart. Set `capture_guard='enforce'` and restart to re-enable. Disable and apply before removing the package if normal forwarding should resume. For troubleshooting, inspect `nft list table inet boxctl_capture_guard`, `nft list flowtables` and the manager system log.

## Blackhole during restart

Enable **Blackhole during restart** (`coreRestartGuard`, stored as `CORE_RESTART_GUARD`) for additional LAN protection when restarting a running core from the panel. It requires gateway mode and disabled software and hardware flow offload. A fresh Start or Stop does not install this block.

Before the previous generation stops, Boxctl installs `inet boxctl_guard` in one nftables transaction. It covers the selected LAN, the previous generation’s included interfaces or detected LAN minus its exclusions, and any still-protected ingress. Previous ingress alone grants no trusted route. A detected WAN in the protected list aborts the restart. On IPv4 and IPv6, prerouting drops TCP and UDP port 53 even to the router. It allows other router-local management, broadcast, multicast and trusted local routes, then drops other TCP and UDP before capture. Forwarding to untrusted interfaces is also blocked. Use the router IP for administration while DNS is blocked.

The table has no timer. If replacement and rollback both fail, fix the fault and use **Start**. Stop, manager shutdown, `fw stop`, service cleanup, a normal fw4 reload and a manager crash leave the block in place. A replacement manager adopts it even in start-stopped mode. It converts live legacy timed sets atomically. Previously expired entries cannot be recovered. A full router reboot or external ruleset flush loses this in-kernel block. The independent capture guard has its own boot policy.

Before releasing the block, including on cleanup retries, Boxctl checks the active generation, nft ownership, routing and firewall state, DNS configuration, running core, controller and required DNS readiness. To deliberately release protection without those checks, disable the option in Settings or run `boxctl fw guard-off` from the correct installation root. The panel’s **Firewall cleanup** action also removes the block and stops the core while preserving the setting for future restarts. These actions can restore direct forwarding where the separate capture policy permits it. Inspect `nft list table inet boxctl_guard` to confirm the live state.

The VM fixture checks origin delivery for TCP and UDP on both IP families before, during and after a restart. It checks separate DNS and transport drop counters during the live restart. It replays the same table for slower DNS, local management, fw4 reload and renamed egress tests. A second scenario replays the saved table, kills both processes, checks that management-only startup and Stop retain the block, then verifies recovery after Start.

## Connections actions

**Close core connections** calls `DELETE /api/v1/core/connections`. **Reset router connections** requires a separate confirmation and calls `POST /api/v1/router/connections/reset` with `{"confirm":true}`. Both use normal management authentication and CSRF protection. The router action is exposed by the gateway-owning manager.

The reset attempts the active core close, reconciles the enforced capture guard, retires the previous fw4 flowtable if present, and issues an unfiltered Linux conntrack delete with `AF_UNSPEC` in the router network namespace. A kernel netlink acknowledgement confirms the conntrack flush. This invalidates IPv4 and IPv6 tracking and NAT across protocols, including flows of other clients and applications. SSH or the panel can be interrupted. Clients can immediately create new entries, and a surviving local or peer TCP socket can continue without an RST. Completion describes the requested operations, rather than a count of terminated sockets or confirmation from a physical offload driver.

Existing allowed DIRECT sockets may continue transmitting immediately, especially without NAT and with Linux loose TCP tracking. New flows can connect immediately wherever the current policy permits. With capture protection off, reset supplies no ongoing packet block. With protection enforced, stale protected paths return to the guarded forwarding path. Router input stays available, although losing a NAT mapping or the core connection can interrupt the management session.

For an attempted operation the HTTP 200 data envelope contains four fields.

| Field | Values |
| --- | --- |
| `status` | `complete` when core close and conntrack flush succeed and offload is retired or absent, `partial` when at least one operation changed state but another was unsuccessful, `failed` when no successful action was confirmed |
| `core` | `closed`, `unavailable`, `failed` |
| `conntrack` | `flushed`, `failed` |
| `offload` | `retired` after verified nft flowtable replacement or removal, `none` when absent, `failed` when forwarding reconciliation or retirement could not be verified |

The nft guard never invokes the router-wide reset automatically. The APK dependency `kmod-nf-conntrack-netlink` supplies the kernel interface used by reset. A missing interface or rejected request produces an unconfirmed conntrack result.

## Verification

The disposable OpenWrt ARM64 suite uses synthetic client and origin namespaces. It observes persistent TCP/UDP traffic on both families, kernel flowtable admission, changes in bytes received at the origin, DIRECT controls and router management. It checks reset results with the core stopped and running. The surrounding suite checks engine switches, TPROXY and TUN capture with controller-observed connections, management recovery, procd reload and firewall cleanup. No physical NIC or hardware-offload test is part of this fixture.

In the OpenWrt ARM64 fixture with Mihomo 1.19.34 and sing-box 1.14.8, fw4 admitted all four established TCP/UDP streams to software offload before the policy change. The kernel reported a new flowtable handle after the change. The origins received zero additional protected bytes through core stop and firewall reload. Both DIRECT controls continued, including the same IPv4 NAT conntrack ID. The fw4 boot rules also blocked the streams with the independent table removed. With the senders paused, a confirmed reset removed the four tracked tuples from both families. After rollback, the core observed the captured transfer and the DIRECT control completed independently.

The continuous reset fixture enables TCP loose tracking and disables NAT. A malformed synthetic fw4 include interrupts a real policy change. All four established streams still advance at their direct origins and show `[OFFLOAD]` while the independent guard already contains the new drop rule. The senders run throughout the confirmed reset. The fixture compares origin byte counts immediately after the response and five seconds later, checks the kernel flowtable handle and old conntrack IDs, and opens fresh allowed and protected connections. The DIRECT controls and panel remain reachable. New UDP reaches the origins again after the policy explicitly allows it.

The direction fixture then stops the core and uses the recovery command to replay synthetic published plans in that VM. It measures data at each direct origin while the router itself sends IPv4/IPv6 TCP and UDP across a confirmed reset. It records reverse-original conntrack tuples and continued write attempts on the same UDP sockets. The fixture checks known-LAN source, endpoint and port exemptions, a reverse-original forwarded tuple without a known boundary, an already-established inbound TCP service, fresh panel access, LAN IPv6 DNS, and the difference between NTP server responses and client requests from port 123.

One recorded software-offload run on manager `aa424c7` produced these byte counts in TCP4, UDP4, TCP6, UDP6 order. The forwarded origins increased from `791/658/385/252` to `924/791/518/385` immediately before reset. They held at `945/812/539/406` at the response, five seconds later and after fresh probes. All four prior conntrack IDs disappeared and the fw4 handle changed from 2546 to 2656. A second reset with the core stopped reported partial success. Its router-originated streams held at `28/105/21/70` at the response and after the kernel recorded all four with the remote peer as conntrack origin. Absolute counts vary with timing.

Run `tests/integration/run.sh --mihomo /path/to/arm64/mihomo --sing-box /path/to/arm64/sing-box` against the disposable image. The output directory contains the flowtable listings, conntrack observations and origin byte counts under `guard-flows/`, with the continuous send results under `guard-flows/continuous-reset/`. The recovered core and DIRECT transfer results are in `traffic.tsv`. Add `--legacy-manager /path/to/pre-guard-arm64-boxctl` to exercise a failed bundle upgrade and verify the restored legacy packet path.
