#!/bin/sh
# Invoked only inside the isolated VM, with restart-guard.sh's two namespaces.
set -eu
out=$1 cookie=$2 csrf=$3
api=http://192.168.111.1:9091/api/v1
mkdir -p "$out"
pids=
cleanup() {
	for pid in $pids; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
save() {
	curl -fsS --max-time 90 --cookie "$cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -X PUT --data "$1" "$api/settings" >/dev/null
}
reset() {
	curl -fsS --max-time 30 --cookie "$cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data '{"confirm":true}' "$api/router/connections/reset"
}
capture_counts() { wc -c "$out/TCP4.rx" "$out/UDP4.rx" "$out/TCP6.rx" "$out/UDP6.rx"; }
# Ordinary IPv6 has no match in this generation's IPv4 selective allowlist.
save '{"bypassTCPPorts":[],"bypassUDPPorts":[]}'
# fw4 must know the fixture egress so its normal reload preserves forwarding.
ubus call network add_dynamic '{"name":"guardwan","proto":"none","device":"bgr-new"}'
ubus call network add_dynamic '{"name":"guardlan","proto":"none","device":"bgr-lan"}'
uci add_list 'firewall.@zone[0].network=guardlan'
uci add_list 'firewall.@zone[1].network=guardwan'
uci add_list 'firewall.@zone[1].device=bgr-new'
uci set 'firewall.@defaults[0].flow_offloading=1'
uci commit firewall
fw4 reload
ip link set bgr-lan master br-lan
ip link set bgr-lan up
ip address replace 192.0.2.1/24 dev bgr-new
ip -6 address replace fd41:2::1/64 dev bgr-new nodad
nft -a list flowtable inet fw4 ft >"$out/fw4-ft-before"
grep -q 'bgr-new' "$out/fw4-ft-before"
grep -q 'bgr-lan' "$out/fw4-ft-before"
nft list chain inet fw4 forward | grep -Eq 'flow (add|offload) @ft'
for family in 4 6; do
	case "$family" in 4) host=192.0.2.2 ;; 6) host='[fd41:2::2]' ;; esac
	for stream in TCP UDP DIRECT; do
		proto=$stream port=853 key=$stream$family
		if [ "$stream" = DIRECT ]; then proto=TCP; port=854; fi
		socket=$proto$family
		case "$proto" in TCP) listener=LISTEN ;; UDP) listener=RECVFROM ;; esac
		ip netns exec bgr-origin socat "$socket-$listener:$port,bind=$host,reuseaddr,fork" "SYSTEM:tee -a $out/$key.rx" 2>"$out/$key.server" &
		pids="$pids $!"
		sleep 1
		(while :; do echo ping; sleep 1; done) | ip netns exec bgr-client socat - "$socket:$host:$port" >"$out/$key.echo" 2>"$out/$key.client" &
		pids="$pids $!"
	done
done
flows() {
	for family in ipv4 ipv6; do
		for proto in tcp udp; do
			conntrack -L -f "$family" -p "$proto" --dport 853 2>/dev/null
		done
	done
}
for _ in $(seq 1 30); do
	flows >"$out/before.ct"
	[ "$(grep -c '\[OFFLOAD\]' "$out/before.ct" || true)" -ge 4 ] && break
	sleep 1
done
[ "$(grep -c '\[OFFLOAD\]' "$out/before.ct" || true)" -eq 4 ]
for key in TCP4 UDP4 TCP6 UDP6; do [ -s "$out/$key.echo" ]; done

# All four old sockets continue transmitting during the policy transition.
before4=$(wc -c <"$out/DIRECT4.echo")
before6=$(wc -c <"$out/DIRECT6.echo")
conntrack -L -f ipv4 -p tcp --dport 854 -o id 2>/dev/null | sed -n 's/.* id=\([0-9]*\).*/\1/p' >"$out/direct-id-before"
[ -s "$out/direct-id-before" ]
save '{"blockDoT":true}'
nft -a list flowtable inet fw4 ft >"$out/fw4-ft-after"
sleep 1
capture_counts >"$out/blocked-start"
sleep 2
capture_counts >"$out/blocked-end"
cmp "$out/blocked-start" "$out/blocked-end"
flows >"$out/after.ct"
if grep -q '\[OFFLOAD\]' "$out/after.ct"; then exit 1; fi
ip netns exec bgr-client ping -c1 -W1 192.0.2.2 >/dev/null
# Stop and firewall reload must preserve enforcement even without a core.
curl -fsS --cookie "$cookie" -H "X-CSRF-Token: $csrf" -X POST "$api/service/stop" >/dev/null
fw4 reload
sleep 3
nft list table inet boxctl_capture_guard >"$out/guard.nft"
nft list chain inet fw4 boxctl_guard_original >>"$out/guard.nft"
grep -Eq 'counter packets [1-9][0-9]* bytes .* drop' "$out/guard.nft"
capture_counts >"$out/stopped"
cmp "$out/blocked-end" "$out/stopped"
# Exercise fw4's boot copy alone, as on a reboot before the manager restores
# its independent table. The namespace and every sender belong to this VM.
nft delete table inet boxctl_capture_guard
sleep 3
capture_counts >"$out/fw4-only"
cmp "$out/stopped" "$out/fw4-only"
nft list chain inet fw4 boxctl_guard_original >"$out/fw4-only.nft"
grep -Eq 'counter packets [1-9][0-9]* bytes .* drop' "$out/fw4-only.nft"
BOXCTL_ROOT=/opt/boxctl /opt/boxctl/bin/boxctl fw guard-restore
nft list table inet boxctl_capture_guard >/dev/null
curl -fsS --cookie "$cookie" "$api/status" >/dev/null
[ "$(wc -c <"$out/DIRECT4.echo")" -gt "$before4" ]
[ "$(wc -c <"$out/DIRECT6.echo")" -gt "$before6" ]
conntrack -L -f ipv4 -p tcp --dport 854 -o id 2>/dev/null | sed -n 's/.* id=\([0-9]*\).*/\1/p' >"$out/direct-id-after"
cmp "$out/direct-id-before" "$out/direct-id-after"
# Freeze the synthetic senders before reset so tuples cannot immediately recur.
for pid in $pids; do kill -STOP "$pid" 2>/dev/null || true; done
reset >"$out/reset.json"
jq -e '.data.conntrack == "flushed" and .data.status == "partial"' "$out/reset.json" >/dev/null
flows >"$out/reset.ct"
[ ! -s "$out/reset.ct" ]
for pid in $pids; do kill -CONT "$pid" 2>/dev/null || true; done
cleanup
pids=
save '{"blockDoT":false,"bypassTCPPorts":[],"bypassUDPPorts":[]}'
curl -fsS --cookie "$cookie" -H "X-CSRF-Token: $csrf" -X POST "$api/service/start" >/dev/null
# Hold a duplicate listener to make the *validated* target fail at runtime.
# Prove a rollback occurred (different core PID), and that broad capture on
# sing-box blocks IPv6 which the selective Mihomo generation forwards.
probe6() {
	expected=$1 label=$2
	ip netns exec bgr-origin socat -u UDP6-RECVFROM:18555,bind='[fd41:2::2]',reuseaddr "OPEN:$out/$label.rx,creat,trunc" &
	receiver=$!
	sleep 1
	echo "probe-$label" | ip netns exec bgr-client socat -u - 'UDP6:[fd41:2::2]:18555'
	sleep 1
	kill "$receiver" 2>/dev/null || true
	wait "$receiver" 2>/dev/null || true
	if [ "$expected" = delivered ]; then grep -qx "probe-$label" "$out/$label.rx"; else [ ! -s "$out/$label.rx" ]; fi
}
switch_to() {
	curl -sS --max-time 120 --cookie "$cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data '{"confirmRestart":true}' -w '%{http_code}' -o "$out/$2.json" "$api/profiles/$1/activate"
}
probe6 delivered selective-v6
[ "$(switch_to 'sing-box:IntegrationSing' broad)" = 200 ]
probe6 blocked broad-v6
[ "$(switch_to 'mihomo:IntegrationMihomo' selective)" = 200 ]
probe6 delivered recovered-v6
ip netns exec bgr-origin ip addr add 198.18.25.25/32 dev bgr-origin
ip route replace 198.18.25.25/32 via 192.0.2.2 dev bgr-new
curl -fsS --cookie "$cookie" -H "X-CSRF-Token: $csrf" -X POST "$api/service/stop" >/dev/null
ip netns exec bgr-client ping -c1 -W1 198.18.25.25 >/dev/null
ip netns exec bgr-origin socat -u UDP4-RECVFROM:18555,bind=198.18.25.25 "OPEN:$out/selective-down.rx,creat,trunc" &
receiver=$!
sleep 1
echo protected | ip netns exec bgr-client socat -u - UDP4:198.18.25.25:18555
sleep 1
kill "$receiver" 2>/dev/null || true
wait "$receiver" 2>/dev/null || true
[ ! -s "$out/selective-down.rx" ]
curl -fsS --cookie "$cookie" -H "X-CSRF-Token: $csrf" -X POST "$api/service/start" >/dev/null
previous_pid=$(pidof mihomo)
socat TCP4-LISTEN:35555,bind=127.0.0.1,reuseaddr,fork EXEC:cat &
pids="$!"
sleep 1
jq '.inbounds=[{type:"mixed",tag:"busy-test",listen:"127.0.0.1",listen_port:35555}]' /mnt/integration-input/fixtures/config.json >/tmp/guard-busy.json
jq -n --rawfile content /tmp/guard-busy.json '{engine:"sing-box",name:"GuardBusy",content:$content}' >/tmp/guard-profile.json
curl -fsS --cookie "$cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data-binary @/tmp/guard-profile.json "$api/profiles" >/dev/null
[ "$(switch_to 'sing-box:GuardBusy' failed-target)" = 500 ]
[ -n "$(pidof mihomo)" ]
[ "$(pidof mihomo)" != "$previous_pid" ]
probe6 delivered rolled-back-selective-v6
reset >"$out/reset-running.json"
jq -e '.data.status == "complete"' "$out/reset-running.json" >/dev/null
sh /mnt/integration-input/guest/router-reset-flows.sh "$out/continuous-reset" "$cookie" "$csrf"
uci del_list 'firewall.@zone[1].device=bgr-new'
uci del_list 'firewall.@zone[1].network=guardwan'
uci del_list 'firewall.@zone[0].network=guardlan'
uci set 'firewall.@defaults[0].flow_offloading=0'
uci commit firewall
fw4 reload
curl -fsS --cookie "$cookie" "$api/status" | jq '.data | {healthy,core,selectedEngine,runningEngine,activeProfile,transition}' >"$out/rollback-status.json"
