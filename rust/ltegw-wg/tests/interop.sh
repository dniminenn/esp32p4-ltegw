#!/usr/bin/env bash
# Interop with the Linux kernel's WireGuard. The kernel interface is created in the root
# namespace and moved into a temporary one, so its UDP socket stays in the root namespace
# where examples/interop.rs reaches it on 127.0.0.1, while 172.31.254.1/30 lives in the
# namespace. Needs `sudo -n` for ip and wg. Everything is removed on exit.
set -euo pipefail

kernel_up() {
	sudo -n ip link add "$WG_IF" type wireguard
	sudo -n wg set "$WG_IF" listen-port "$WG_PORT" private-key "$WG_DIR/kernel.key" \
		peer "$OUR_PUB" allowed-ips 0.0.0.0/0
	sudo -n ip link set "$WG_IF" netns "$WG_NS"
	sudo -n ip -n "$WG_NS" address add 172.31.254.1/30 dev "$WG_IF"
	sudo -n ip -n "$WG_NS" link set "$WG_IF" mtu 1340 up
}

# Called back by the test binary.
if [[ -n "${LTEGW_WG_HOOK:-}" ]]; then
	case "$1" in
	latest-handshake) sudo -n ip netns exec "$WG_NS" wg show "$WG_IF" latest-handshakes | awk '{print $2}' ;;
	transfer) sudo -n ip netns exec "$WG_NS" wg show "$WG_IF" transfer | awk '{print $2, $3}' ;;
	failover)
		sudo -n ip -n "$WG_NS" link del "$WG_IF"
		kernel_up
		;;
	*) exit 2 ;;
	esac
	exit 0
fi

CRATE=$(cd "$(dirname "$0")/.." && pwd)
SELF="$CRATE/tests/interop.sh"
export WG_NS="ltegwwg-$$"
export WG_IF="ltgw$$"
mkdir -p "$CRATE/target"
WG_DIR=$(mktemp -d -p "$CRATE/target" interop.XXXXXX)
export WG_DIR

cleanup() {
	sudo -n ip netns del "$WG_NS" 2>/dev/null || true
	sudo -n ip link del "$WG_IF" 2>/dev/null || true
	rm -rf "$WG_DIR"
}
trap cleanup EXIT INT TERM

while :; do
	WG_PORT=$((40000 + RANDOM % 20000))
	[[ -z "$(ss -Hlun "sport = :$WG_PORT")" ]] && break
done
export WG_PORT

/usr/bin/cargo build --release --example interop --manifest-path "$CRATE/Cargo.toml"
BIN="$CRATE/target/release/examples/interop"

(umask 077 && wg genkey >"$WG_DIR/kernel.key" && wg genkey >"$WG_DIR/our.key")
KERNEL_PUB=$(wg pubkey <"$WG_DIR/kernel.key")
OUR_PUB=$(wg pubkey <"$WG_DIR/our.key")
export OUR_PUB

sudo -n ip netns add "$WG_NS"
sudo -n ip -n "$WG_NS" link set lo up
kernel_up
echo "namespace $WG_NS, interface $WG_IF (mtu 1340, 172.31.254.1/30), kernel port $WG_PORT"
echo "our public key from wg pubkey: $(base64 -d <<<"$OUR_PUB" | od -An -tx1 | tr -d " \n")"

status=0
LTEGW_WG_HOOK=1 "$BIN" "$WG_DIR/our.key" "$KERNEL_PUB" "127.0.0.1:$WG_PORT" "$SELF" || status=$?

echo "== kernel view at the end"
sudo -n ip netns exec "$WG_NS" wg show "$WG_IF"

cleanup
trap - EXIT INT TERM
echo "== cleanup check"
left=$( (sudo -n ip netns list; ip -br link show type wireguard) | grep -E "ltegwwg-$$|ltgw$$" || true)
if [[ -n "$left" ]]; then
	echo "LEFT BEHIND: $left"
	exit 1
fi
echo "no namespace or interface left"
exit "$status"
