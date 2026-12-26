#!/usr/bin/env bash
# Side-by-side Wireshark material: one client over plain Tor, one over the obfs4 bridge.
# Usage: obfs4/compare.sh [rounds=5]     (needs sudo for tcpdump on lo)
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/lib.sh"
require_running
command -v tcpdump >/dev/null || die "tcpdump required (sudo apt install tcpdump)"

rounds="${1:-5}"
[[ $rounds =~ ^[0-9]+$ ]] || die "rounds must be a number"
SUDO=(); [[ $EUID -eq 0 ]] || { SUDO=(sudo); sudo -v; }
pcap="$RUN/obfs4_vs_plain.pcap"
duration=$((rounds * 12 + 10))

start_target
trap stop_target EXIT

"${SUDO[@]}" rm -f "$pcap"
"${SUDO[@]}" timeout -s INT "$duration" tcpdump -i lo -nn -U -Z "$(id -un)" -w "$pcap" tcp >/dev/null 2>&1 &
cap_pid=$!
sleep 2

fetch() { # <label> <socks-port>
  curl -sS --max-time 30 -o /dev/null -w "$1 -> HTTP %{http_code}\n" \
    --socks5-hostname "127.0.0.1:$2" "http://127.0.0.1:$TARGET_PORT/" || log "$1 fetch failed"
}
for ((i = 1; i <= rounds; i++)); do
  fetch "plain-tor" "${SOCKS[plain]}"
  fetch "obfs4    " "${SOCKS[obfs4]}"
done
wait "$cap_pid" || true

echo
"$PY" "$LAB_A/scripts/circuits.py" --control "plain=${CTL[plain]}" "obfs4=${CTL[obfs4]}" || true

relay_ports="$(grep -hEi '^ORPort' "$RUN"/net/nodes/*/torrc | awk '{n=split($2,a,":"); print a[n]}' | sort -un | paste -sd' ' -)"
echo
echo "Capture : $pcap"
echo "Open it : wireshark '$pcap'"
echo "  plain Tor client (source $PLAIN_BIND_IP) : ip.addr == $PLAIN_BIND_IP"
echo "      -> right-click a stream > Decode As > TLS on the relay ORPorts: $relay_ports"
echo "  obfs4 client                              : tcp.port == $BRIDGE_PT_PORT"
echo "      -> no TLS handshake, no certificate, just high-entropy bytes"

if command -v tshark >/dev/null; then
  dargs=(); for p in $relay_ports; do dargs+=(-d "tcp.port==$p,tls"); done
  plain_tls="$(tshark -r "$pcap" "${dargs[@]}" -Y "ip.addr==$PLAIN_BIND_IP && tls.handshake" 2>/dev/null | wc -l)"
  obfs_tls="$(tshark -r "$pcap" "${dargs[@]}" -Y "tcp.port==$BRIDGE_PT_PORT && tls" 2>/dev/null | wc -l)"
  obfs_pk="$(tshark -r "$pcap" -Y "tcp.port==$BRIDGE_PT_PORT && tcp.len>0" 2>/dev/null | wc -l)"
  echo
  echo "tshark summary: plain-Tor TLS handshake packets=$plain_tls | obfs4 TLS packets=$obfs_tls (data packets=$obfs_pk)"
fi
