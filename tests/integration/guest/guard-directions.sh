#!/bin/sh
# Disposable VM only. Replay synthetic published classifiers through the actual
# guard recovery command while the core is stopped and management stays live.
set -eu
out=$1 cookie=$2 csrf=$3
api=http://192.168.111.1:9091/api/v1
root=/opt/boxctl
snapshot=$root/.boxctl/capture-guard.json
mkdir -p "$out"
action() {
	curl -fsS --max-time 45 --cookie "$cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data "${2:-}" "$api/$1"
}
restore() { BOXCTL_ROOT="$root" "$root/bin/boxctl" fw guard-restore; }
pids=
cleanup() {
	for pid in $pids; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
action service/stop >/dev/null
cp "$snapshot" "$out/previous.json"
jq -e 'length == 1 and (.[0].GuardLANInterfaces | index("br-lan")) != null and (.[0].ExcludeInterfaces | index("guard-unused")) != null' "$snapshot" >/dev/null
apply() {
	jq ".[0] | . + {InterceptOutput:true, BlockDoT:false, CaptureCIDRs:[\"203.0.113.251/32\"], CaptureCIDRsConfigured:true, BypassCIDRs:[], BypassCIDRsConfigured:true, SourceBypassCIDRs:[], ProxyServerCIDRs:[], BypassTCPPorts:[], BypassUDPPorts:[], BypassUIDs:[], ProxyOnlyTCPPorts:[], ProxyOnlyUDPPorts:[]} | $1 | [.]" "$out/previous.json" >"$snapshot.tmp"
	mv "$snapshot.tmp" "$snapshot"
	restore
}
# Unmarked incoming management TCP continues on its accepted socket. Exercise
# an address that the forthcoming broad output classifier otherwise captures.
socat TCP4-LISTEN:18770,bind=192.168.111.1,reuseaddr,fork EXEC:cat &
pids="$pids $!"
sleep 1
(while echo admin; do sleep 1; done) | ip netns exec bgr-client socat - TCP4:192.168.111.1:18770 >"$out/admin.rx" &
pids="$pids $!"
sleep 1
[ -s "$out/admin.rx" ]
# The selective destination is outside the fixture. The guard must seed the
# existing administrative flow and observe subsequent active opens.
echo 'allow initial sockets' >>"$out/phases"
apply '.'
# Keep fw4's software fast path out of this direction-only subtest. Its
# replacement and continuous traffic were measured by the calling test.
uci set 'firewall.@defaults[0].flow_offloading=0'
uci commit firewall
fw4 reload
nft insert rule inet fw4 input iifname bgr-new meta l4proto '{ tcp, udp }' th sport 18751-18753 accept
nft insert rule inet fw4 forward iifname bgr-new oifname br-lan meta l4proto udp accept
ip -n bgr-client addr add 192.168.111.103/24 dev bgr-client
ip -n bgr-origin addr add 192.0.2.10/32 dev bgr-origin
# Bidirectional sockets. Each endpoint keeps sending before, during and after
# reset. The router is the active opener of both TCP sockets.
for f in 4 6; do
	case "$f" in 4) src=192.0.2.1; dst=192.0.2.2 ;; 6) src='[fd41:2::1]'; dst='[fd41:2::2]' ;; esac
	for proto in TCP UDP; do
		key=$proto$f
		if [ "$proto" = TCP ]; then
			(while echo origin; do sleep 1; done) | ip netns exec bgr-origin socat - "TCP$f-LISTEN:18751,bind=$dst,reuseaddr" >"$out/$key.origin-input" 2>"$out/$key.origin-error" &
			pids="$pids $!"
			sleep 1
			(while echo router; do sleep 1; done) | socat - "TCP$f:$dst:18751,bind=$src:18752" >"$out/$key.router-input" 2>"$out/$key.router-error" &
		else
			ip netns exec bgr-origin /mnt/integration-input/flowpeer "$dst:18751" "$src:18752" origin >"$out/$key.origin-input" 2>"$out/$key.origin-attempts" &
			pids="$pids $!"
			/mnt/integration-input/flowpeer "$src:18752" "$dst:18751" router >"$out/$key.router-input" 2>"$out/$key.router-attempts" &
		fi
		pids="$pids $!"
	done
done
counts() { for k in TCP4 UDP4 TCP6 UDP6; do wc -c <"$out/$k.origin-input"; done; }
sleep 2
echo 'check active socket payloads' >>"$out/phases"
counts >"$out/output-allowed"
awk '$1 == 0 { exit 1 }' "$out/output-allowed"
[ -s "$out/admin.rx" ]
# Broad policy on the real discovered LAN with neither endpoint's interface
# on the exclusion list. Three independent IPv4 exemptions plus IPv6 port.
echo 'broad exemptions' >>"$out/phases"
apply '. + {CaptureCIDRsConfigured:false, CaptureCIDRs:[], SourceBypassCIDRs:["192.168.111.103/32"], ProxyServerCIDRs:["192.0.2.10/32"], BypassUDPPorts:[18761]}'
probe() {
	label=$1 expected=$2 f=$3 src=$4 dst=$5 port=$6
	ip netns exec bgr-origin socat "UDP$f-RECVFROM:$port,bind=$dst,reuseaddr,fork" "SYSTEM:tee -a $out/$label.rx" &
	receiver=$!
	sleep 1
	echo "$label" | ip netns exec bgr-client socat -T1 - "UDP$f:$dst:$port,bind=$src" >"$out/$label.echo"
	sleep 1
	kill "$receiver" 2>/dev/null || true
	wait "$receiver" 2>/dev/null || true
	if [ "$expected" = direct ]; then grep -qx "$label" "$out/$label.rx" && grep -qx "$label" "$out/$label.echo"; else [ ! -s "$out/$label.rx" ]; fi
}
echo 'reset while sending' >>"$out/phases"
for k in UDP4 UDP6; do
	for _ in $(seq 1 5); do grep -q denied "$out/$k.router-attempts" && break; sleep 1; done
	grep -q denied "$out/$k.router-attempts"
done
admin_before=$(wc -c <"$out/admin.rx")
action router/connections/reset '{"confirm":true}' >"$out/reset.json"
jq -e '.data.conntrack == "flushed" and .data.offload=="none"' "$out/reset.json" >/dev/null
counts >"$out/at-reset"
for k in UDP4 UDP6; do grep -c denied "$out/$k.router-attempts" >"$out/$k.at-reset"; done
sleep 5
counts >"$out/after-reset"
cmp "$out/at-reset" "$out/after-reset"
for k in UDP4 UDP6; do [ "$(grep -c denied "$out/$k.router-attempts")" -gt "$(cat "$out/$k.at-reset")" ]; done
[ "$(wc -c <"$out/admin.rx")" -gt "$admin_before" ]
ip netns exec bgr-client curl -fsS --max-time 4 "$api/setup" >/dev/null
# The router's original TCP/UDP client is now the conntrack reply direction.
# A peer-to-router packet may take several retransmit intervals for TCP.
echo 'check reverse conntrack associations' >>"$out/phases"
for f in ipv4 ipv6; do
	case "$f" in ipv4) origin=192.0.2.2; local=192.0.2.1 ;; ipv6) origin=fd41:2::2; local=fd41:2::1 ;; esac
	for proto in tcp udp; do
		seen="$out/reverse-$f-$proto.ct"
		for _ in $(seq 1 25); do
			conntrack -L -f "$f" -p "$proto" --orig-src "$origin" --orig-dst "$local" --sport 18751 --dport 18752 -o id >"$seen" 2>/dev/null
			[ ! -s "$seen" ] || break
			sleep 1
		done
		[ -s "$seen" ]
	done
done
counts >"$out/after-reassociation"
cmp "$out/at-reset" "$out/after-reassociation"
echo 'broad DIRECT and LAN service controls' >>"$out/phases"
probe source direct 4 192.168.111.103 192.0.2.2 18762
probe endpoint direct 4 192.168.111.102 192.0.2.10 18762
probe bypass-port direct 4 192.168.111.102 192.0.2.2 18761
probe bypass-port6 direct 6 '[fd41:1::2]' '[fd41:2::2]' 18761
probe broad-protected blocked 4 192.168.111.102 192.0.2.2 18762
ip netns exec bgr-client curl -fsS --max-time 4 "$api/setup" >/dev/null
# Real IPv6 DNS service reply from dnsmasq back to the LAN, despite a broad
# output classifier. The fixed ID and QR flag identify its answer.
printf '\022\064\001\000\000\001\000\000\000\000\000\000\011localhost\000\000\001\000\001' |
	ip netns exec bgr-client socat -T2 - 'UDP6:[fd41:1::1]:53,bind=[fd41:1::2]' >"$out/dns6.reply"
dd if="$out/dns6.reply" of="$out/dns6.header" bs=1 count=3 2>/dev/null
printf '\022\064\205' | cmp - "$out/dns6.header"
# NTP mode 4 is a server response. Mode 3 with identical socket addresses is
# a router-originated request and must still follow the capture policy.
/etc/init.d/sysntpd stop 2>/dev/null || true
ip netns exec bgr-client socat -u 'UDP6-RECV:18780,bind=[fd41:1::2]' "OPEN:$out/ntp6.rx,creat,append" &
pids="$pids $!"
sleep 1
for mode in server client; do
	case "$mode" in server) byte='\044'; expected=sent ;; client) byte='\043'; expected=denied ;; esac
	{ printf '%b' "$byte"; dd if=/dev/zero bs=47 count=1 2>/dev/null; } |
		/mnt/integration-input/flowpeer '[fd41:1::1]:123' '[fd41:1::2]:18780' --send-stdin >"$out/ntp6-$mode.result"
	grep -qx "$expected" "$out/ntp6-$mode.result"
done
sleep 1
[ "$(wc -c <"$out/ntp6.rx")" -eq 48 ]
dd if="$out/ntp6.rx" of="$out/ntp6.mode" bs=1 count=1 2>/dev/null
printf '$' | cmp - "$out/ntp6.mode"
# Remove all directional topology evidence. Seed a reverse-original forwarded
# UDP tuple during the allowed generation then replay a selective classifier.
echo 'exercise ambiguous interfaces' >>"$out/phases"
apply '. + {GuardLANInterfaces:[]}'
ip netns exec bgr-client socat -u UDP4-RECV:18765,bind=192.168.111.102,reuseaddr OPEN:/dev/null &
pids="$pids $!"
ip netns exec bgr-origin socat -u UDP4-RECV:18764,bind=192.0.2.2,reuseaddr "OPEN:$out/unknown.rx,creat,append" &
pids="$pids $!"
sleep 1
echo inbound | ip netns exec bgr-origin socat -u - UDP4:192.168.111.102:18765,bind=192.0.2.2:18764,reuseaddr
echo permitted | ip netns exec bgr-client socat -u - UDP4:192.0.2.2:18764,bind=192.168.111.102:18765,reuseaddr
sleep 1
grep -qx permitted "$out/unknown.rx"
conntrack -L -f ipv4 -p udp --orig-src 192.0.2.2 --orig-dst 192.168.111.102 --sport 18764 --dport 18765 -o id >"$out/unknown-reverse.ct" 2>/dev/null
[ -s "$out/unknown-reverse.ct" ]
apply '. + {GuardLANInterfaces:[],CaptureCIDRs:["192.0.2.2/32"]}'
echo protected | ip netns exec bgr-client socat -u - UDP4:192.0.2.2:18764,bind=192.168.111.102:18765,reuseaddr
sleep 1
[ "$(cat "$out/unknown.rx")" = permitted ]
probe unknown-direct direct 4 192.168.111.102 192.0.2.10 18768
probe unknown-direct6 direct 6 '[fd41:1::2]' '[fd41:2::2]' 18768
apply '. + {GuardLANInterfaces:[],CaptureCIDRs:[],CaptureCIDRsConfigured:false,BypassCIDRs:["192.168.111.102/32","192.0.2.10/32"]}'
probe unknown-broad-direct direct 4 192.168.111.102 192.0.2.10 18768
nft list table inet boxctl_capture_replies >"$out/passive-sockets.nft"
# Reproduce the updater's local TCP connection. The original route points to
# the origin; mark-based policy routing reinjects via lo. Both guard copies
# must admit local delivery and block the same mark if that route disappears.
ip -n bgr-origin addr add 192.0.2.68/32 dev bgr-origin
apply '. + {Mode:"tproxy", CaptureCIDRs:["192.0.2.68/32"]}'
fw4 reload
socat TCP4-LISTEN:18769,bind=127.0.0.1,ip-transparent,reuseaddr,fork 'SYSTEM:echo captured' &
pids="$pids $!"
ip netns exec bgr-origin socat TCP4-LISTEN:18768,bind=192.0.2.68,reuseaddr,fork "SYSTEM:touch $out/update-bypass; echo bypass" &
pids="$pids $!"
ip route add local 192.0.2.68/32 dev lo table 299
ip rule add pref 950 fwmark 1 lookup 299
nft -f - <<'NFT'
table inet boxctl_update_fixture {
 chain mark_update {
  type route hook output priority mangle; policy accept;
  ip daddr 192.0.2.68 tcp dport 18768 meta mark set 1
 }
 chain capture_update {
  type filter hook prerouting priority mangle; policy accept;
  iifname lo meta mark 1 tcp dport 18768 tproxy ip to 127.0.0.1:18769
 }
}
NFT
sleep 1
echo probe | socat -T3 - TCP4:192.0.2.68:18768,connect-timeout=3 >"$out/update-response"
grep -qx captured "$out/update-response"
ip rule del pref 950 fwmark 1 lookup 299
ip route del local 192.0.2.68/32 dev lo table 299
if echo probe | socat -T2 - TCP4:192.0.2.68:18768,connect-timeout=2; then exit 1; fi
[ ! -e "$out/update-bypass" ]
nft list chain inet boxctl_capture_guard boxctl_guard_routed_output >"$out/update-egress.nft"
nft list chain inet fw4 boxctl_guard_routed_output >>"$out/update-egress.nft"
grep -Eq 'oifname != "lo" counter packets [1-9][0-9]* bytes' "$out/update-egress.nft"
nft delete table inet boxctl_update_fixture
ip -n bgr-origin addr del 192.0.2.68/32 dev bgr-origin

echo 'recover actual plan' >>"$out/phases"
cp "$out/previous.json" "$snapshot"
restore
action service/start >/dev/null
