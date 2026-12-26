#!/usr/bin/env bash
# Verify the running lab: bootstrap, loopback isolation, exit + onion reachability, client auth,
# then print real circuits (guard/middle/exit) from each client's ControlPort via stem.
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_running

fail=0
pass() { log "PASS  $*"; }
bad()  { log "FAIL  $*"; fail=1; }
fetch() { # <socks-port> <url> -> prints body, returns curl rc
  curl -fsS --max-time "${3:-60}" --socks5-hostname "127.0.0.1:$1" "$2"
}

for n in hs bridge plain obfs4 unauth; do
  grep -q 'Bootstrapped 100%' "$(inst_dir "$n")/tor.log" && pass "$n bootstrapped" || bad "$n not bootstrapped"
done
if check_isolation; then pass "all lab sockets are loopback-only (no external listeners or peers)"; else bad "non-loopback socket(s) listed above"; fi

ONION="$(<"$RUN/onion.txt")"
CH_SOCKS="$(torrc_port "$(client_torrc)" SocksPort)"
CH_CTL="$(torrc_port "$(client_torrc)" ControlPort)"
start_target
trap stop_target EXIT

body="$(fetch "$CH_SOCKS" "http://127.0.0.1:$TARGET_PORT/" 2>/dev/null)" && pass "chutney client -> exit -> loopback origin: $body" || bad "chutney client could not reach origin through an exit"
body="$(fetch "${SOCKS[obfs4]}" "http://127.0.0.1:$TARGET_PORT/" 2>/dev/null)" && pass "obfs4 client -> bridge -> exit -> origin: $body" || bad "obfs4 client could not reach origin"
body="$(fetch "${SOCKS[plain]}" "http://$ONION/health" 90 2>/dev/null)" && pass "authorized client reached onion service: $body" || bad "authorized client could not reach onion service"
if fetch "${SOCKS[unauth]}" "http://$ONION/health" 60 >/dev/null 2>&1; then
  bad "UNAUTHORIZED client reached the onion service"
else
  pass "unauthorized client was refused by the onion service"
fi

echo
"$PY" "$LAB_A/scripts/circuits.py" --control "chutney-client=$CH_CTL" "plain=${CTL[plain]}" "obfs4=${CTL[obfs4]}" "unauth=${CTL[unauth]}" || true
echo
((fail == 0)) && log "verify: ALL CHECKS PASSED" || log "verify: FAILURES (see above; logs in $RUN/inst/*/tor.log)"
exit "$fail"
