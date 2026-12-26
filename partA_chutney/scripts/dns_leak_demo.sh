#!/usr/bin/env bash
# DNS leak demo: curl via socks5:// (client resolves locally -> LEAK) vs socks5h:// (name sent
# through the Tor circuit; only the exit resolves it, using the lab's private stub resolver).
#
# Evidence is a tcpdump of port-53 traffic on lo per run:
#   queries to the system resolver (e.g. 127.0.0.53)  = leaked by the client
#   queries to 127.0.0.77 (stub, used only by Tor exits) = resolved inside Tor, not a client leak
# Needs sudo (tcpdump, binding the stub to :53).
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_running
command -v tcpdump >/dev/null || die "tcpdump required (sudo apt install tcpdump)"

SUDO=(); [[ $EUID -eq 0 ]] || { SUDO=(sudo); sudo -v; }
SOCKS_PORT="$(torrc_port "$(client_torrc)" SocksPort)"
resolver="$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf)"
case "$resolver" in
  127.* | ::1) IFACE=lo ;;
  *) IFACE=any; log "WARNING: system resolver $resolver is not on loopback; capturing on 'any' (the leaked name is a reserved .test domain)" ;;
esac

cleanup() {
  stop_target
  if [[ -f $RUN/dns_stub.pid ]]; then
    "${SUDO[@]}" kill "$(<"$RUN/dns_stub.pid")" 2>/dev/null || true
    "${SUDO[@]}" rm -f "$RUN/dns_stub.pid"
  fi
}
trap cleanup EXIT

start_target
"${SUDO[@]}" rm -f "$RUN/dns_stub.pid"
"${SUDO[@]}" "$PY" "$LAB_A/dns_leak/dns_stub.py" --bind "$DNS_STUB_IP" --port 53 \
  --name "$LEAK_DOMAIN" --answer 127.0.0.1 --pidfile "$RUN/dns_stub.pid" >"$RUN/dns_stub.log" 2>&1 &
for _ in $(seq 20); do [[ -s $RUN/dns_stub.pid ]] && break; sleep 0.25; done
[[ -s $RUN/dns_stub.pid ]] || { cat "$RUN/dns_stub.log" >&2; die "DNS stub failed to start"; }

dom_re="${LEAK_DOMAIN//./\\.}"
stub_re="${DNS_STUB_IP//./\\.}"

run_case() { # <scheme> ; sets CASE_LEAK, CASE_VIA_EXIT
  local scheme="$1" pcap="$RUN/dns_${1}.pcap" rc=0 code tp qlines
  "${SUDO[@]}" rm -f "$pcap"
  "${SUDO[@]}" timeout -s INT 16 tcpdump -i "$IFACE" -nn -U -Z "$(id -un)" -w "$pcap" 'udp port 53' >/dev/null 2>&1 &
  tp=$!
  sleep 2
  code="$(curl -sS --max-time 12 -o /dev/null -w '%{http_code}' \
          --proxy "${scheme}://127.0.0.1:${SOCKS_PORT}" "http://${LEAK_DOMAIN}:${TARGET_PORT}/" 2>&1)" || rc=$?
  wait "$tp" || true

  qlines="$("${SUDO[@]}" tcpdump -nn -r "$pcap" 2>/dev/null | grep -E "> [0-9.]+\.53: .*A\? ${dom_re}\." || true)"
  CASE_VIA_EXIT="$(grep -Ec "> ${stub_re}\.53:" <<<"$qlines" || true)"
  CASE_LEAK="$(grep -Evc "> ${stub_re}\.53:" <<<"$qlines" || true)"
  [[ -n $qlines ]] || { CASE_VIA_EXIT=0; CASE_LEAK=0; }

  echo
  echo "=== ${scheme}://  curl rc=$rc result='${code}'"
  echo "--- DNS queries for ${LEAK_DOMAIN} seen on ${IFACE}:"
  [[ -n $qlines ]] && sed 's/^/    /' <<<"$qlines" || echo "    (none)"
  echo "--- sent to system resolver (client leak): $CASE_LEAK | sent to Tor-exit stub resolver: $CASE_VIA_EXIT"
}

run_case socks5
leak_a=$CASE_LEAK
run_case socks5h
leak_b=$CASE_LEAK
via_exit_b=$CASE_VIA_EXIT

echo
echo "================= VERDICT ================="
((leak_a > 0)) && echo "socks5://  : LEAK     - the client asked the local resolver for the name before using Tor" \
               || echo "socks5://  : no query seen (unexpected; check resolver config / pcap $RUN/dns_socks5.pcap)"
if ((leak_b == 0 && via_exit_b > 0)); then
  echo "socks5h:// : NO LEAK  - the client sent the hostname through the circuit; only the exit resolved it"
elif ((leak_b == 0)); then
  echo "socks5h:// : NO LEAK on the client (the exit did not query the stub; check $RUN/dns_stub.log)"
else
  echo "socks5h:// : LEAK DETECTED (unexpected)"
fi
echo "pcaps: $RUN/dns_socks5.pcap  $RUN/dns_socks5h.pcap   (Wireshark filter: dns)"
((leak_a > 0 && leak_b == 0))
