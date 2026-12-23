#!/bin/sh
# Called only by the isolated OpenWrt suite, with the synthetic router running.
set -eu
out=$1 cookie=$2 csrf=$3
api=http://192.168.111.1:9091/api/v1
failure_include=/etc/nftables.d/99-reset-fixture.nft
mkdir -p "$out"
pids=
cleanup() {
	rm -f "$failure_include"
	for pid in $pids; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
settings() {
	curl -sS --max-time 60 --cookie "$cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT --data "$1" -o "$out/settings.json" -w '%{http_code}' "$api/settings"
}
counts() {
	for k in TCP4 UDP4 TCP6 UDP6; do wc -c <"$out/$k.rx"; done
}
flows() {
	for family in ipv4 ipv6; do
		case "$family" in ipv4) destination=192.0.2.3 ;; ipv6) destination=fd41:2::3 ;; esac
		for proto in tcp udp; do
			conntrack -L -f "$family" -p "$proto" --dst "$destination" --dport 853 -o id 2>/dev/null
		done
	done
}
[ "$(settings '{"interfaceMode":"exclude","autoDetectWAN":false,"excludedInterfaces":["guard-unused"]}')" = 200 ]
# No masquerade: old TCP sockets can survive a conntrack flush and be
# picked up midstream by loose tracking. Keep the receiver's route intact.
uci set 'firewall.@zone[1].masq=0'
uci commit firewall
fw4 reload
[ "$(cat /proc/sys/net/netfilter/nf_conntrack_tcp_loose)" = 1 ]
ip netns exec bgr-origin ip addr add 192.0.2.3/32 dev bgr-origin
ip netns exec bgr-origin ip -6 addr add fd41:2::3/128 dev bgr-origin nodad
for family in 4 6; do
	case "$family" in
		4) host=192.0.2.3; client=192.168.111.102 ;;
		6) host='[fd41:2::3]'; client='[fd41:1::2]' ;;
	esac
	for stream in TCP UDP DIRECT; do
		proto=$stream port=853 key=$stream$family
		if [ "$stream" = DIRECT ]; then proto=TCP; port=18554; fi
		case "$proto" in TCP) listener=LISTEN ;; UDP) listener=RECVFROM ;; esac
		ip netns exec bgr-origin socat "$proto$family-$listener:$port,bind=$host,reuseaddr,fork" "SYSTEM:tee -a $out/$key.rx" 2>"$out/$key.server" &
		pids="$pids $!"
		sleep 1
		(while echo packet; do socat -T0.05 -u UDP4-RECV:0,bind=127.0.0.1 /dev/null || exit 1; done) | ip netns exec bgr-client socat - "$proto$family:$host:$port,bind=$client" >"$out/$key.echo" 2>"$out/$key.client" &
		pids="$pids $!"
	done
done
for _ in $(seq 1 30); do
	flows >"$out/before.ct"
	[ "$(grep -c '\[OFFLOAD\]' "$out/before.ct" || true)" -eq 4 ] && break
	sleep 1
done
[ "$(grep -c '\[OFFLOAD\]' "$out/before.ct" || true)" -eq 4 ]
grep -q 'src=192.0.2.3 dst=192.168.111.102' "$out/before.ct"
grep -q 'src=fd41:2::3 dst=fd41:1::2' "$out/before.ct"
nft -a list flowtable inet fw4 ft >"$out/before.ft"
# Stage a real policy update while fw4 cannot compile a synthetic include.
# The independent guard is active, but the cached paths predate that guard.
[ ! -e "$failure_include" ]
echo 'invalid_vm_fixture_syntax' >"$failure_include"
code=$(settings '{"blockDoT":true}')
rm "$failure_include"
[ "$code" -ge 400 ]
nft list table inet boxctl_capture_guard >"$out/pending.nft"
grep -q '853 counter .*drop' "$out/pending.nft"
counts >"$out/before-stale"
sleep 1
counts >"$out/while-stale"
awk 'NR == FNR { previous[FNR]=$1; next } $1 <= previous[FNR] { exit 1 } END { if (NR != 8) exit 1 }' "$out/before-stale" "$out/while-stale"
flows >"$out/stale.ct"
[ "$(grep -c '\[OFFLOAD\]' "$out/stale.ct" || true)" -eq 4 ]
# Reproduce the UI sequence. Core close alone cannot retire a stale
# kernel flow. Compare the same senders, table handle and conntrack IDs.
snapshot_routes() {
 for family in -4 -6; do
  ip "$family" rule show
  ip "$family" route show table all | sed 's/ expires [^ ]*//g' | sort
 done
}
snapshot_routes >"$out/before.routes"
curl -fsS --max-time 30 --cookie "$cookie" -H "X-CSRF-Token: $csrf" -X DELETE "$api/core/connections" >/dev/null
sleep 1
flows >"$out/core.ct"
counts >"$out/core.rx"
nft -a list flowtable inet fw4 ft >"$out/core.ft"
cmp "$out/before.ft" "$out/core.ft"
for phase in stale core; do
 sed -n 's/.* id=\([0-9][0-9]*\).*/\1/p' "$out/$phase.ct" | sort >"$out/$phase.sorted"
done
cmp "$out/stale.sorted" "$out/core.sorted"
awk 'NR == FNR { previous[FNR]=$1; next } $1 <= previous[FNR] { exit 1 } END { if (NR != 8) exit 1 }' "$out/while-stale" "$out/core.rx"
snapshot_routes >"$out/core.routes"
cmp "$out/before.routes" "$out/core.routes"
# No sender is paused or replaced. Sample immediately at the HTTP response
# and again after multiple TCP retransmits / hundreds of UDP sends.
curl -fsS --max-time 40 --cookie "$cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data '{"confirm":true}' "$api/router/connections/reset" >"$out/result.json"
counts >"$out/at-response"
snapshot_routes >"$out/router.routes"
cmp "$out/before.routes" "$out/router.routes"
direct4=$(wc -c <"$out/DIRECT4.echo")
direct6=$(wc -c <"$out/DIRECT6.echo")
sleep 5
counts >"$out/after-response"
flows >"$out/after.ct"
nft -a list flowtable inet fw4 ft >"$out/after.ft"
cmp "$out/at-response" "$out/after-response"
handle() { sed -n 's/.*flowtable ft { # handle \([0-9][0-9]*\).*/\1/p' "$1"; }
old_handle=$(handle "$out/before.ft")
new_handle=$(handle "$out/after.ft")
[ -n "$old_handle" ] && [ -n "$new_handle" ] && [ "$old_handle" != "$new_handle" ] || exit 1
# Collect only IDs for the original tuples (any replacement entries may
# already exist because every synthetic sender is still running).
for phase in stale after; do
	sed -n 's/.* id=\([0-9][0-9]*\).*/\1/p' "$out/$phase.ct" >"$out/$phase.ids"
done
[ "$(wc -l <"$out/stale.ids")" -eq 4 ]
if grep -Fxf "$out/stale.ids" "$out/after.ids"; then exit 1; fi
jq -e '.data == {status:"complete",core:"closed",conntrack:"flushed",offload:"retired"}' "$out/result.json" >/dev/null
[ "$(wc -c <"$out/DIRECT4.echo")" -gt "$direct4" ]
[ "$(wc -c <"$out/DIRECT6.echo")" -gt "$direct6" ]
curl -fsS --cookie "$cookie" "$api/status" >/dev/null
# A fresh source port on either family still follows the enforced policy.
for family in 4 6; do
	case "$family" in 4) host=192.0.2.3 ;; 6) host='[fd41:2::3]' ;; esac
	echo new | ip netns exec bgr-client socat -u - "UDP$family:$host:853"
	if echo new | ip netns exec bgr-client socat -T1 - "TCP$family:$host:853,connect-timeout=1" 2>/dev/null | grep -q new; then exit 1; fi
	echo new | ip netns exec bgr-client socat -T2 - "TCP$family:$host:18554" | grep -q new
done
counts >"$out/after-new"
cmp "$out/after-response" "$out/after-new"
[ "$(settings '{"blockDoT":false}')" = 200 ]
# DoT is DIRECT again; a new UDP flow reaches each origin under the new plan.
for family in 4 6; do
	case "$family" in 4) host=192.0.2.3 ;; 6) host='[fd41:2::3]' ;; esac
	echo restored | ip netns exec bgr-client socat -u - "UDP$family:$host:853"
done
sleep 1
for family in 4 6; do grep -q restored "$out/UDP$family.rx"; done
sh /mnt/integration-input/guest/guard-directions.sh "$out/directions" "$cookie" "$csrf"
[ "$(settings '{"interfaceMode":"explicit","includedInterfaces":["br-lan"],"excludedInterfaces":[]}')" = 200 ]
uci set 'firewall.@zone[1].masq=1'
uci commit firewall
fw4 reload
