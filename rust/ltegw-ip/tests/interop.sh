#!/bin/bash
# The stack on a TAP device against the Linux network stack in a namespace, untagged and on VLAN 100.
# Needs passwordless sudo for ip, tcpdump, nmap, curl and python3 inside the namespace. Uses 198.18.0.0/24 only and
# removes the namespace and the TAP device on exit.
#
#   tests/interop.sh [WORKDIR]
set -uo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
TOOL="$HERE/tests/interop_tool.py"
BIN="$HERE/target/release/examples/interop"
NS=ltgw-interop
TAP=ltgtap0
WORK=${1:-$(mktemp -d)}
US=198.18.0.2
MET=198.18.0.10
ADM=198.18.0.11
EP=198.18.0.12
BAD=198.18.0.13
NTP=198.18.0.14
URL=http://$US:9105
OUR_MAC=02:4c:54:45:00:02

FAILS=0
HARNESS=
CAP=

nsx() { sudo -n ip netns exec "$NS" "$@"; }
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
stat_of() { sed -n "s/^ *$1: \([0-9]*\),/\1/p" "$D/stats" | head -1; }
events() { cat "$D/events"; }

cleanup() {
	[ -n "$HARNESS" ] && { touch "$D/stop"; sleep 0.5; kill "$HARNESS" 2>/dev/null; wait "$HARNESS" 2>/dev/null; }
	HARNESS=
	if sudo -n ip netns list | grep -qw "$NS"; then
		sudo -n ip netns pids "$NS" | xargs -r sudo -n kill 2>/dev/null
		sleep 0.3
		sudo -n ip -n "$NS" tuntap del dev "$TAP" mode tap 2>/dev/null
		sudo -n ip netns del "$NS"
	fi
	sudo -n ip tuntap del dev "$TAP" mode tap 2>/dev/null
	true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

(cd "$HERE" && cargo build --release --example interop -q) || exit 1

# Captures on the Linux side; CAP is the pid of the last one started.
cap_start() {
	sudo -n ip netns exec "$NS" tcpdump -i "$2" -n -U -w - "${@:3}" >"$D/$1.pcap" 2>/dev/null &
	CAP=$!
	sleep 1
}
cap_stop() { sleep 0.5; sudo -n kill -TERM "$1" 2>/dev/null; wait "$1" 2>/dev/null; }
pcount() { tcpdump -n -r "$1" "${@:2}" 2>/dev/null | wc -l; }
later() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a != "" && b != "" && a + 0 > b + 0) }'; }
ping_ok() { nsx ping -c 3 -i 0.2 -W 1 -I $BAD $US | grep -q ' 3 received'; }
arp_ok() { sudo -n ip -n "$NS" neigh show $US | grep -q $OUR_MAC; }

run_mode() {
	local mode=$1 vlan_arg=() ifc=$TAP mtu=1500
	D=$WORK/$mode
	rm -rf "$D"; mkdir -p "$D"
	echo "=== $mode ==="
	if [ "$mode" = vlan ]; then vlan_arg=(--vlan 100); ifc=$TAP.100; mtu=1504; fi

	# Pages the harness serves; the checks compare against these files byte for byte.
	python3 -I -c 'import sys
lines = b"".join(b"lte_gw_counter_%d %d\n" % (i, i * 7919) for i in range(400))
sys.stdout.buffer.write(lines[:7000])' >"$D/metrics.txt"
	head -c 16384 /dev/urandom | base64 -w 76 | head -c 16384 >"$D/log.txt"
	printf 'version 42 slot ota_1 state on trial' >"$D/version.txt"

	sudo -n ip netns add "$NS"
	nsx sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
	sudo -n ip tuntap add dev "$TAP" mode tap user "$(id -u)"
	sudo -n ip link set "$TAP" mtu $mtu
	"$BIN" --tap "$TAP" --dir "$D" "${vlan_arg[@]}" >"$D/harness.log" 2>&1 &
	HARNESS=$!
	for _ in $(seq 50); do [ -e "$D/attached" ] && break; sleep 0.1; done
	[ -e "$D/attached" ] || { fail "$mode: harness did not attach"; cat "$D/harness.log"; return; }
	head -1 "$D/harness.log"
	sudo -n ip link set "$TAP" netns "$NS"
	nsx ip link set lo up
	nsx ip link set "$TAP" up
	if [ "$mode" = vlan ]; then
		nsx ip link add link "$TAP" name "$ifc" type vlan id 100
		nsx ip link set "$ifc" mtu 1500 up
	fi
	nsx ip addr add 198.18.0.1/24 dev "$ifc"
	for a in $MET $ADM $EP $BAD $NTP; do nsx ip addr add $a/24 dev "$ifc"; done
	touch "$D/go"
	sleep 0.5

	# One capture over the whole run for the no-reset, no-unreachable checks.
	cap_start all "$ifc"
	local allcap=$CAP

	# ping and ARP
	check "$mode: ping" ping_ok
	check "$mode: ARP resolved to our MAC" arp_ok
	local got ms limit
	nsx ping -c 200 -i 0.002 -W 1 -q -I $BAD $US >"$D/ping" 2>&1
	got=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' "$D/ping")
	ms=$(sed -n 's/.* time \([0-9]*\)ms.*/\1/p' "$D/ping")
	limit=$((20 + ${ms:-0} * 20 / 1000 + 2))
	echo "     200 pings 2 ms apart over ${ms} ms: $got answered, at most $limit allowed (20/s, burst 20)"
	check "$mode: ping rate limited" test "${got:-0}" -ge 20 -a "${got:-0}" -le $limit

	# HTTP readers
	for who in $MET $ADM; do
		nsx curl -sS -m 5 --interface $who -D "$D/hdr" -o - $URL/metrics >"$D/metrics.got"
		check "$mode: GET /metrics from $who byte for byte" cmp -s "$D/metrics.got" "$D/metrics.txt"
		check "$mode: /metrics Content-Type" grep -q 'Content-Type: text/plain; version=0.0.4' "$D/hdr"
	done
	local t0 rc
	t0=$(date +%s.%N)
	nsx curl -sS -m 5 --interface $BAD -o /dev/null $URL/metrics 2>"$D/bad.err"; rc=$?
	echo "     from $BAD: curl exit $rc after $(awk -v a="$(date +%s.%N)" -v b="$t0" 'BEGIN { printf "%.1f", a - b }') s: $(cat "$D/bad.err")"
	check "$mode: unauthorised times out (exit 28, not refused)" test $rc -eq 28
	nsx curl -sS -m 5 --interface $ADM -o - $URL/log >"$D/log.got"
	check "$mode: GET /log 16 KB from admin" cmp -s "$D/log.got" "$D/log.txt"
	nsx curl -sS -m 5 --interface $ADM -o - $URL/version >"$D/version.got"
	check "$mode: GET /version from admin" bash -c "printf '%s\n' \"\$(cat $D/version.txt)\" | cmp -s - $D/version.got"
	for p in log version; do
		got=$(nsx curl -sS -m 5 --interface $MET -o /dev/null -w '%{http_code}' $URL/$p)
		check "$mode: GET /$p from metrics_ip is 404" test "$got" = 404
	done
	got=$(nsx curl -sS -m 5 --interface $ADM -o /dev/null -w '%{http_code}' $URL/nothing)
	check "$mode: unknown path 404" test "$got" = 404
	check "$mode: reader_served reported" test "$(grep -c ' served$' "$D/events")" -ge 4

	# Updates
	head -c 716800 /dev/urandom >"$D/up700"
	head -c 2621440 /dev/urandom >"$D/up2500"
	local n=0 file size
	for file in up700 up2500; do
		n=$((n + 1))
		nsx curl -sS -m 60 --interface $ADM --local-port $((47100 + n)) --data-binary @"$D/$file" -H 'Content-Type: application/octet-stream' \
			-o - -w '\n%{http_code}' $URL/update >"$D/$file.reply"
		sleep 0.3
		size=$(stat -c %s "$D/$file")
		check "$mode: POST /update $file: 200 accepted, restarting" \
			bash -c "printf 'accepted, restarting\n\n200' | cmp -s - $D/$file.reply"
		check "$mode: $file: sink got exactly the bytes" \
			bash -c "[ \"\$(sha256sum <$D/$file)\" = \"\$(sha256sum <$D/update-$n.bin)\" ]"
		check "$mode: $file: begin, finish ok, restart" \
			bash -c "grep -q 'begin $n $size' $D/events && grep -q 'finish $n $size Ok' $D/events && [ \$(grep -c ' restart$' $D/events) -eq $n ]"
	done
	# Each restart came after that upload's client sent its FIN, so after the connection had closed both ways.
	sleep 1
	local fin restart
	for n in 1 2; do
		fin=$(tcpdump -tt -n -r "$D/all.pcap" "src $ADM and src port $((47100 + n)) and tcp[tcpflags] & tcp-fin != 0" 2>/dev/null | head -1 | cut -d' ' -f1)
		restart=$(grep ' restart$' "$D/events" | sed -n "${n}p" | cut -d' ' -f2)
		echo "     upload $n: client FIN at $fin, restart requested at $restart"
		check "$mode: upload $n: restart requested after the connection closed" later "$restart" "$fin"
	done
	n=2

	# A body shorter than its Content-Length: the client dies midway.
	nsx curl -sS -m 60 --interface $ADM --limit-rate 200k --data-binary @"$D/up2500" -o /dev/null $URL/update 2>/dev/null &
	local cpid=$!
	sleep 2
	sudo -n kill -9 $(nsx pgrep -f 'limit-rate 200k') 2>/dev/null
	wait $cpid 2>/dev/null
	sleep 1
	n=$((n + 1))
	check "$mode: killed upload ends in abort" grep -q "abort $n " "$D/events"
	nsx curl -sS -m 5 --interface $MET -o - $URL/metrics >"$D/metrics.got"
	check "$mode: service answers after the killed upload" cmp -s "$D/metrics.got" "$D/metrics.txt"
	# Refusals from the sink map to their replies.
	{ printf 'OLDER'; head -c 70000 /dev/zero; } >"$D/older"
	got=$(nsx curl -sS -m 10 --interface $ADM --data-binary @"$D/older" -o - -w ' %{http_code}' $URL/update)
	check "$mode: older image 409" test "$got" = "image is older than the running one
 409"
	n=$((n + 1))
	# From metrics_ip: 404 and the sink never hears of it.
	local begins
	begins=$(grep -c ' begin ' "$D/events")
	got=$(nsx curl -sS -m 10 --interface $MET --data-binary @"$D/up700" -o /dev/null -w '%{http_code}' $URL/update)
	check "$mode: update from metrics_ip is 404" test "$got" = 404
	check "$mode: sink not called for metrics_ip" test "$(grep -c ' begin ' "$D/events")" -eq "$begins"
	got=$(nsx curl -sS -m 10 --interface $ADM -H 'Content-Length: 100' --data-binary 'x' -o - -w ' %{http_code}' $URL/update 2>/dev/null)
	echo "     short Content-Length: $(echo $got)"

	# UDP to and from the tunnel endpoint; the harness echoes what udp_in got with udp_send.
	echo "     UDP from the endpoint:"
	check "$mode: UDP from $EP:51820 echoed intact up to 1472" nsx python3 -I "$TOOL" echo $EP 51820 51844 1,100,1000,1400,1472 yes
	check "$mode: UDP 1473 (fragmented) dropped" nsx python3 -I "$TOOL" echo $EP 51820 51844 1473 no
	check "$mode: UDP from another port dropped" nsx python3 -I "$TOOL" echo $EP 51821 51844 100 no
	check "$mode: UDP from another address dropped" nsx python3 -I "$TOOL" echo $BAD 51820 51844 100 no
	check "$mode: UDP to another port dropped" nsx python3 -I "$TOOL" echo $EP 51820 51845 100 no
	check "$mode: NTP from $NTP:123 reaches the hook" nsx python3 -I "$TOOL" echo $NTP 123 123 48 yes
	check "$mode: NTP from another address dropped" nsx python3 -I "$TOOL" echo $BAD 123 123 48 no

	# Port scans
	echo "     nmap from admin_ip:"
	nsx nmap -sS -p- -Pn -n -T4 --max-retries 1 --min-rate 3000 -S $ADM -e "$ifc" $US -oG - 2>&1 | tee "$D/nmap-admin" | grep -E '^Host|Ports' | sed 's/^/       /'
	check "$mode: nmap admin: only 9105 open, rest filtered" \
		bash -c "grep -q 'Ports: 9105/open/tcp' $D/nmap-admin && grep -q 'Ignored State: filtered (65534)' $D/nmap-admin"
	echo "     nmap from the unauthorised address:"
	nsx nmap -sS -p- -Pn -n -T4 --max-retries 1 --min-rate 3000 -S $BAD -e "$ifc" $US -oG - 2>&1 | tee "$D/nmap-bad" | grep -E '^Host|Ports|Ignored' | sed 's/^/       /'
	check "$mode: nmap unauthorised: everything filtered" \
		bash -c "! grep -q '/open/' $D/nmap-bad && ! grep -q '/closed/' $D/nmap-bad && grep -q 'Host: $US' $D/nmap-bad"

	# Frames on the wrong side of the tag get no answer at all.
	local vd0 vd1
	vd0=$(stat_of vlan_dropped)
	# Linux keeps refreshing its own neighbour entry for us; those replies go to its MAC and are not answers.
	local lmac
	lmac=$(sudo -n ip -n "$NS" -br link show "$TAP" | awk '{print $3}')
	cap_start wrongtag "$TAP" "ether src $OUR_MAC and not (arp and ether dst $lmac)"
	local wcap=$CAP
	if [ "$mode" = vlan ]; then
		nsx python3 -I "$TOOL" raw "$TAP" none
		nsx python3 -I "$TOOL" raw "$TAP" 73
	else
		nsx python3 -I "$TOOL" raw "$TAP" 100
		nsx python3 -I "$TOOL" raw "$TAP" 0
	fi
	sleep 1
	cap_stop $wcap
	vd1=$(stat_of vlan_dropped)
	echo "     frames from our MAC during that: $(pcount "$D/wrongtag.pcap"), vlan_dropped $vd0 -> $vd1"
	check "$mode: wrongly tagged or untagged frames get no answer" \
		test "$(pcount "$D/wrongtag.pcap")" -eq 0 -a $((vd1 - vd0)) -ge 24

	# Throughput sanity
	head -c 20971520 /dev/urandom >"$D/up20m"
	got=$(nsx curl -sS -m 120 --interface $ADM --data-binary @"$D/up20m" -o /dev/null -w '%{http_code} %{speed_upload} %{time_total}' $URL/update)
	n=$((n + 1))
	echo "     20 MB POST: code, bytes/s, seconds: $got ($(echo "$got" | awk '{printf "%.0f Mbit/s", $2 * 8 / 1e6}'))"
	check "$mode: 20 MB upload intact" bash -c "[ \"\$(sha256sum <$D/up20m)\" = \"\$(sha256sum <$D/update-$n.bin)\" ]"
	nsx python3 -I "$TOOL" flood $EP 51820 20000 1400
	rm -f "$D/up20m" "$D"/update-*.bin

	# What left the stack over the whole run, from Linux's side of the wire.
	cap_stop $allcap
	local icmp_err rst_other rst_9105 tcp_other udp_other
	icmp_err=$(pcount "$D/all.pcap" "src $US and icmp and icmp[icmptype] != icmp-echoreply")
	rst_other=$(pcount "$D/all.pcap" "src $US and tcp and src port not 9105 and tcp[tcpflags] & tcp-rst != 0")
	rst_9105=$(pcount "$D/all.pcap" "src $US and tcp src port 9105 and tcp[tcpflags] & tcp-rst != 0")
	tcp_other=$(pcount "$D/all.pcap" "src $US and tcp and src port not 9105")
	udp_other=$(pcount "$D/all.pcap" "src $US and udp and not src port 51844 and not src port 123")
	echo "     from $US: ICMP other than echo reply $icmp_err, TCP not from 9105 $tcp_other, RST from 9105 $rst_9105, UDP from other ports $udp_other"
	check "$mode: no ICMP errors ever" test "$icmp_err" -eq 0
	check "$mode: no TCP from any port but 9105, so no resets for filtered ports" test "$tcp_other" -eq 0 -a "$rst_other" -eq 0
	check "$mode: no UDP from other ports" test "$udp_other" -eq 0

	touch "$D/stop"
	wait $HARNESS
	HARNESS=
	echo "     harness counters:"
	grep -E 'frames_|dropped|filtered|accept_|rst|udp_|ntp_|busy|rate|malformed|not_ipv4|metrics|log:|version|update_ok|update_failed|aborted|head_' "$D/stats" | sed 's/^ */       /'
	tail -3 "$D/events" | sed 's/^/     event /'
	cleanup
}

run_mode untagged
run_mode vlan

echo "=== leftovers ==="
sudo -n ip netns list
ip -br link | grep -E "ltg|$TAP" || echo "no TAP or namespace of ours left"
echo "=== $FAILS failed ==="
[ $FAILS -eq 0 ]
