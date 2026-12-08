#!/bin/sh
# A failed first preparation has no destination pool yet. The configured
# reserved prefix below may still be selected by the eventual core.
set -eu
out=$1
mkdir -p "$out"
ip netns add first-client
ip netns add first-origin
ip link add fs-lan type veth peer name client netns first-client
ip link add fs-wan type veth peer name origin netns first-origin
ip link set fs-lan master br-lan
ip link set fs-lan up
ip link set fs-wan up
ip addr add 192.0.2.1/24 dev fs-wan
ip -n first-client link set client up
ip -n first-client addr add 192.168.111.102/24 dev client
ip -n first-client route add default via 192.168.111.1
ip -n first-origin link set origin up
ip -n first-origin addr add 192.0.2.2/24 dev origin
ip -n first-origin route add default via 192.0.2.1
nft insert rule inet fw4 forward iifname br-lan oifname fs-wan accept
ip netns exec first-origin socat -u UDP4-RECV:18559,bind=192.0.2.2 "OPEN:$out/origin.rx,creat,append" &
receiver=$!
cleanup() {
	kill "$receiver" 2>/dev/null || true
	ip netns del first-client
	ip netns del first-origin
	fw4 reload
}
trap cleanup EXIT
sleep 1
echo before | ip netns exec first-client socat -u - UDP4:192.0.2.2:18559
sleep 1
grep -qx before "$out/origin.rx"
printf 'not: [valid YAML\n' >/opt/boxctl/config.yaml
/etc/init.d/boxctl start
for _ in $(seq 1 30); do
	if nft list table inet boxctl_capture_guard >/dev/null 2>&1 && curl -fsS http://192.168.111.1:9091/api/v1/setup >/dev/null; then break; fi
	sleep 1
done
echo protected | ip netns exec first-client socat -u - UDP4:192.0.2.2:18559
sleep 1
[ "$(cat "$out/origin.rx")" = before ]
nft list table inet boxctl_capture_guard >"$out/guard.nft"
grep -Eq 'counter packets [1-9][0-9]* bytes .* drop' "$out/guard.nft"
ip netns exec first-client curl -fsS --max-time 3 http://192.168.111.1:9091/api/v1/setup >/dev/null
