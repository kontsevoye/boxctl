#!/bin/sh
set -eu
umask 077

# Runs only inside the disposable OpenWrt integration VM.
output=$1
manager_pid=$2
core_pid=$3
csrf_token=$4
api=http://192.168.111.1:9091/api/v1
cookie_jar=/tmp/boxctl-integration-cookies
root=/opt/boxctl
restart_pid=
probe_pids=
probe_dir=$(mktemp -d /tmp/restart-probes.XXXXXX)

cleanup() {
	result=$?
	set +e
	kill -CONT "$manager_pid" "$core_pid" 2>/dev/null
	if [ "$result" != 0 ]; then
		probe_snapshot failure
		nft list ruleset >"$output/restart-failure.nft"
	fi
	for pid in $probe_pids; do kill "$pid" 2>/dev/null; done
	cp "$probe_dir"/* "$output/"
	[ -z "$restart_pid" ] || wait "$restart_pid"
	BOXCTL_ROOT="$root" "$root/bin/boxctl" fw guard-off >/dev/null 2>&1
	ip netns del bgr-client
	ip netns del bgr-origin
	ip link del bgr-lan
	ip link del bgr-wan
	ip link del bgr-new
	ip -6 address del fd41:1::1/64 dev br-lan
	for chain in input forward; do
		while :; do
			handle=$(nft -a list chain inet fw4 "$chain" 2>/dev/null | awk '/comment "boxctl-guard-integration"/ { print $NF; exit }')
			[ -n "$handle" ] || break
			nft delete rule inet fw4 "$chain" handle "$handle" >/dev/null 2>&1 || break
		done
	done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

put_setting() {
	curl --fail --silent --show-error --max-time 15 --cookie "$cookie_jar" \
		-H 'Content-Type: application/json' -H "X-CSRF-Token: $csrf_token" \
		-X PUT --data "$1" "$api/settings"
}

allow_fixture() {
	nft insert rule inet fw4 input iifname "$1" meta l4proto ipv6-icmp accept comment "boxctl-guard-integration"
	nft insert rule inet fw4 forward iifname br-lan oifname "$1" counter accept comment "boxctl-guard-integration"
	nft insert rule inet fw4 forward iifname "$1" oifname br-lan accept comment "boxctl-guard-integration"
}

ping_origin() {
	ip netns exec bgr-client ping -c 1 -W 1 192.0.2.2 &&
		ip netns exec bgr-client ping -6 -c 1 -W 1 fd41:2::2
}

wait_origin() {
    baseline_remaining=10
    until ping_origin; do
        baseline_remaining=$((baseline_remaining - 1))
        [ "$baseline_remaining" -gt 0 ] || return 1
        sleep 1
    done
}

client_dns() {
	ip netns exec bgr-client nslookup -type=a "$1.boxctl.integration" 192.168.111.1
}

dns6() {
	printf '\022\064\001\000\000\001\000\000\000\000\000\000\011localhost\000\000\001\000\001' |
		ip netns exec bgr-client socat -T2 - 'UDP6:[fd41:1::1]:53,bind=[fd41:1::2]' >"$output/dns6-$1.reply"
}

# Keep the delivery oracle on guest tmpfs. The host's 9p share only gets
# snapshots, never a concurrent reader and writer for the same file.
probe_snapshot() {
	{
		ip netns exec bgr-origin nft list table inet probe
		ip netns exec bgr-origin cat /proc/net/snmp /proc/net/snmp6 /proc/net/udp /proc/net/udp6
		ip netns exec bgr-client cat /proc/net/snmp /proc/net/snmp6
		nft -a list chain inet fw4 forward
		ip route get 192.0.2.2
		ip -6 route get fd41:2::2
		ip neigh show
	} >"$output/restart-$1.stats" 2>&1
}

# Poll only the receiver. Never retransmit a lost marker. Exact comparison
# also rejects delayed deliveries from either protected interval.
check_origin() {
	case "$1" in
		before|live) printf 'before\n' ;;
		restored|blocked) printf 'before\nrestored\n' ;;
		after) printf 'before\nrestored\nafter\n' ;;
	esac >"$probe_dir/expected"
	for key in TCP4 TCP6 UDP4 UDP6; do
		rx="$probe_dir/restart-$key.rx"
		remaining=4
		until cmp -s "$probe_dir/expected" "$rx"; do
			if [ "$remaining" -eq 0 ]; then
				echo "Unexpected $key delivery at $1" >&2
				cat "$rx" >&2
				return 1
			fi
			sleep 1
			remaining=$((remaining - 1))
		done
	done
}

origin_probes() {
	stage=$1
	tcp_pids=
	udp_pids=
	for family in 4 6; do
		case "$family" in 4) host=192.0.2.2 ;; 6) host='[fd41:2::2]' ;; esac
		for proto in TCP UDP; do
			key=$proto$family
			rx="$probe_dir/restart-$key.rx"
			if [ "$stage" = before ]; then
				: >"$rx"
				# RECV keeps a single unconnected socket for all source ports.
				# No UDP echo, fork, or reply timeout is involved.
				case "$proto" in
					UDP) listener="$key-RECV:18540,bind=$host" ;;
					TCP) listener="$key-LISTEN:18540,bind=$host,reuseaddr,fork" ;;
				esac
				ip netns exec bgr-origin socat -d -d -u "$listener" "OPEN:$rx,append" 2>"$probe_dir/$key.server" &
				probe_pids="$probe_pids $!"
				sleep 1
				kill -0 "$!"
			fi
			dest="$key:$host:18540"
			[ "$proto" != TCP ] || dest="$dest,connect-timeout=1"
			printf '%s\n' "$stage" | ip netns exec bgr-client socat -T1 -u - "$dest" 2>"$probe_dir/$key-$stage.log" &
			case "$proto" in
				TCP) tcp_pids="$tcp_pids $!" ;;
				UDP) udp_pids="$udp_pids $!" ;;
			esac
		done
	done
	for pid in $udp_pids; do wait "$pid"; done
	for pid in $tcp_pids; do
		if ! wait "$pid"; then
			case "$stage" in live|blocked) ;; *) return 1 ;; esac
		fi
	done
	if [ "$stage" != live ]; then
		check_origin "$stage"
		probe_snapshot "$stage"
	fi
}

drop_count() {
	awk -v dns="$2" '
		/meta l4proto/ && /counter packets/ && /drop/ {
			if (($0 ~ /dport/) == dns)
				for (i=1; i<NF; i++) if ($i=="packets") print $(i+1)
		}' "$1"
}

blocked_origin() {
	! ip netns exec bgr-client ping -c 1 -W 1 192.0.2.2 >/dev/null 2>&1 &&
		! ip netns exec bgr-client ping -6 -c 1 -W 1 fd41:2::2 >/dev/null 2>&1
}

ip netns add bgr-client
ip netns add bgr-origin
ip link add bgr-lan type veth peer name bgr-client
ip link set bgr-client netns bgr-client
ip link set bgr-lan master br-lan
ip link set bgr-lan up
ip netns exec bgr-client ip link set lo up
ip netns exec bgr-client sysctl -qw net.ipv6.conf.bgr-client.accept_ra=0 net.ipv6.conf.bgr-client.autoconf=0
ip netns exec bgr-client ip link set bgr-client up
ip netns exec bgr-client ip address add 192.168.111.102/24 dev bgr-client
ip netns exec bgr-client ip route add default via 192.168.111.1
ip -6 address add fd41:1::1/64 dev br-lan nodad
ip netns exec bgr-client ip -6 address add fd41:1::2/64 dev bgr-client nodad
ip netns exec bgr-client ip -6 route add default via fd41:1::1
ip netns exec bgr-client ip -6 route replace fd41:2::/64 via fd41:1::1 dev bgr-client src fd41:1::2
ip link add bgr-wan type veth peer name bgr-origin
ip link set bgr-origin netns bgr-origin
ip link set bgr-wan up
ip address add 192.0.2.1/24 dev bgr-wan
ip -6 address add fd41:2::1/64 dev bgr-wan nodad
ip netns exec bgr-origin ip link set lo up
ip netns exec bgr-origin sysctl -qw net.ipv6.conf.bgr-origin.accept_ra=0 net.ipv6.conf.bgr-origin.autoconf=0
ip netns exec bgr-origin ip link set bgr-origin up
ip netns exec bgr-origin ip address add 192.0.2.2/24 dev bgr-origin
ip netns exec bgr-origin ip -6 address add fd41:2::2/64 dev bgr-origin nodad
ip netns exec bgr-origin ip route add default via 192.0.2.1
ip netns exec bgr-origin ip -6 route add default via fd41:2::1
ip netns exec bgr-origin ip -6 route replace fd41:1::/64 via fd41:2::1 dev bgr-origin src fd41:2::2
allow_fixture bgr-wan
sysctl net.ipv6.conf.all.forwarding
ip -6 route show
ip -6 address show dev br-lan
ip -6 address show dev bgr-wan
wait_origin

# Count arrival independently of the userspace listeners and reply path.
ip netns exec bgr-origin nft -f - <<'NFT'
table inet probe {
	chain incoming {
		type filter hook input priority -10; policy accept;
		ip daddr 192.0.2.2 udp dport 18540 counter
		ip6 daddr fd41:2::2 udp dport 18540 counter
		ip daddr 192.0.2.2 tcp dport 18540 counter
		ip6 daddr fd41:2::2 tcp dport 18540 counter
	}
}
NFT
probe_snapshot baseline
origin_probes before
dns6 before
[ -s "$output/dns6-before.reply" ]
client_dns before-guard >"$output/dns-before-guard.txt" 2>&1
put_setting '{"coreRestartGuard":true}' >"$output/restart-guard-settings.json"
jq -e '.data.coreRestartGuard == true' "$output/restart-guard-settings.json" >/dev/null
if nft list table inet boxctl_guard >/dev/null 2>&1; then exit 1; fi

# Delay the old core's graceful exit to observe the guard before replacement.
kill -STOP "$core_pid"
curl --silent --show-error --max-time 150 --cookie "$cookie_jar" \
	-o "$output/restart-guard-result.json" -w '%{http_code}' \
	-H "X-CSRF-Token: $csrf_token" -X POST "$api/service/restart" >"$output/restart-guard-http-code" &
restart_pid=$!
remaining=10
while ! nft list table inet boxctl_guard >"$output/restart-guard.nft" 2>/dev/null; do
	[ "$remaining" -gt 0 ] || exit 1
	sleep 1
	remaining=$((remaining - 1))
done
curl --fail --silent --max-time 3 --cookie "$cookie_jar" "$api/status" >"$output/restart-guard-active.json"
jq -e '.data.restartGuard.active == true' "$output/restart-guard-active.json" >/dev/null
kill -STOP "$manager_pid"
# The cleanup clock runs even while the manager is stopped. Run all
# five probes concurrently and measure separate DNS and transport drops.
nft list chain inet boxctl_guard restarting >"$output/live-before.nft"
printf '\022\064\001\000\000\001\000\000\000\000\000\000\011localhost\000\000\001\000\001' |
	ip netns exec bgr-client socat -T1 - UDP4:192.168.111.1:53 >"$output/live-dns4.reply" &
dns_pid=$!
origin_probes live
wait "$dns_pid"
nft list chain inet boxctl_guard restarting >"$output/live-restart-guard.nft"
kill -CONT "$core_pid" "$manager_pid"
if ! wait "$restart_pid" || ! grep -Eq '^2[0-9][0-9]$' "$output/restart-guard-http-code"; then
	restart_pid=
	cat "$output/restart-guard-http-code" "$output/restart-guard-result.json" >&2 || true
	logread >"$output/restart-guard-logread.txt" || true
	nft list ruleset >"$output/restart-guard-failure.nft" || true
	curl -sS --max-time 5 --cookie "$cookie_jar" "$api/status" >"$output/restart-guard-failure.json" || true
	exit 1
fi
restart_pid=
[ ! -s "$output/live-dns4.reply" ]
check_origin live
probe_snapshot live
for dns in 0 1; do
	before=$(drop_count "$output/live-before.nft" "$dns")
	after=$(drop_count "$output/live-restart-guard.nft" "$dns")
	required=4
	[ "$dns" = 0 ] || required=1
	[ -n "$before" ] && [ -n "$after" ] || exit 1
	[ "$after" -ge "$((before + required))" ]
done
if nft list table inet boxctl_guard >/dev/null 2>&1; then exit 1; fi
wait_origin
origin_probes restored
# Replay the actual installed rules outside all lifecycle deadlines.
nft -f "$output/restart-guard.nft"
if client_dns during-guard >"$output/dns-during-guard.txt" 2>&1; then
	echo 'LAN DNS answered while restarting' >&2
	exit 1
fi
nft list chain inet boxctl_guard restarting >"$output/restart-guard-dns.nft"
grep -Eq 'dport (53|domain) counter packets [1-9]' "$output/restart-guard-dns.nft"
dns6 blocked
[ ! -s "$output/dns6-blocked.reply" ]
origin_probes blocked
blocked_origin
ip netns exec bgr-client ping -c 1 -W 1 192.168.111.1 >/dev/null
ip netns exec bgr-client ping -6 -c 1 -W 1 fd41:1::1 >/dev/null
/etc/init.d/firewall reload >"$output/restart-guard-fw4-reload.log" 2>&1
allow_fixture bgr-wan
blocked_origin
# A renamed/new egress is still blocked without a WAN-list update.
ip link set bgr-wan down
ip link set bgr-wan name bgr-new
ip link set bgr-new up
ip -6 address replace fd41:2::1/64 dev bgr-new nodad
allow_fixture bgr-new
blocked_origin
probe_snapshot renamed
nft list table inet fw4 >"$output/restart-fw4-renamed.nft"
put_setting '{"coreRestartGuard":false}' >"$output/restart-guard-disabled.json"
if nft list table inet boxctl_guard >/dev/null 2>&1; then exit 1; fi
wait_origin
client_dns after-guard >"$output/dns-after-guard.txt" 2>&1

origin_probes after
dns6 after
[ -s "$output/dns6-after.reply" ]
if grep -Eq 'timeout|expires|gc-interval' "$output/restart-guard.nft"; then exit 1; fi
printf 'restart guard: IPv4/IPv6 restart, router access, fw4 reload, new egress and non-expiring protection passed\n'

sh -x /mnt/integration-input/guest/capture-guard-flows.sh "$output/guard-flows" "$cookie_jar" "$csrf_token"
