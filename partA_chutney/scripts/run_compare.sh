#!/usr/bin/env bash
# Part A vs Part B in one command: start a private real-Tor network with Chutney (3 authorities, 5 relays,
# 3 exits, 1 client; loopback only), measure it and the running OnionSim network the same way, stop Chutney.
#
#   sudo -E bash partA_chutney/scripts/run_compare.sh            # needs CHUTNEY_PATH (a chutney checkout) and tor
#   env: CHUTNEY_PATH, CHUTNEY_DATA_DIR (default /tmp/onionlab-chutney), ONIONSIM_RUN_DIR (default partB_onionsim/run),
#        LATENCY_N (8), WF_LOADS (8)
#
# The OnionSim network must already run (python3 partB_onionsim/scripts/demo.py).  Results:
# partB_onionsim/analysis/partA.json (War Room card 14 and the PDF report read it).
set -Eeuo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_A="$(dirname "$HERE")"
ROOT="$(dirname "$LAB_A")"
: "${CHUTNEY_PATH:?set CHUTNEY_PATH to a chutney checkout (git clone https://gitlab.torproject.org/tpo/core/chutney)}"
export CHUTNEY_DATA_DIR="${CHUTNEY_DATA_DIR:-/tmp/onionlab-chutney}"
RUN_DIR="${ONIONSIM_RUN_DIR:-$ROOT/partB_onionsim/run}"
NET=onionlab-compare
command -v tor >/dev/null || { echo "tor not installed (sudo apt install tor)" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "run with sudo (raw capture on lo)" >&2; exit 1; }
[[ -f $RUN_DIR/authority.key ]] || { echo "OnionSim is not running ($RUN_DIR/authority.key missing): start partB_onionsim/scripts/demo.py" >&2; exit 1; }

# Chutney still imports cgitb/asyncore, removed in Python 3.13+: shim + backport
export PYTHONPATH="$LAB_A/compat${PYTHONPATH:+:$PYTHONPATH}"
python3 -c "import asyncore" 2>/dev/null || pip install --quiet --break-system-packages pyasyncore pyasynchat

mkdir -p "$CHUTNEY_DATA_DIR"
cp "$LAB_A/network/$NET" "$CHUTNEY_PATH/networks/$NET"
cd "$CHUTNEY_PATH"
cleanup() { ./chutney stop "networks/$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
./chutney stop "networks/$NET" >/dev/null 2>&1 || true
./chutney configure "networks/$NET"
# bind every listener explicitly to 127.0.0.1 (works on hosts without IPv6, never exposes a port)
for f in "$CHUTNEY_DATA_DIR"/nodes/*/torrc; do
  sed -i -E 's/^(OrPort|DirPort|ControlPort|SocksPort) ([1-9][0-9]*)$/\1 127.0.0.1:\2/' "$f"
done
./chutney start "networks/$NET"
./chutney wait_for_bootstrap "networks/$NET" || true
sleep 20   # let the client finish bootstrapping its own circuits
CLIENT_DIR="$(ls -d "$CHUTNEY_DATA_DIR"/nodes/*c | head -1)"
SOCKS="$(awk '/^SocksPort/{print $2}' "$CLIENT_DIR/torrc")"
cd "$ROOT"
python3 "$HERE/compare_with_partB.py" --chutney-client-dir "$CLIENT_DIR" --tor-socks "$SOCKS" --run-dir "$RUN_DIR" \
  --latency-n "${LATENCY_N:-8}" --wf-loads "${WF_LOADS:-8}"
