#!/usr/bin/env bash
# Shared helpers for OnionLab Part A. Source this file; do not execute it.
# shellcheck shell=bash

LAB_A="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="${ONIONLAB_RUN:-$LAB_A/run}"
PY="$LAB_A/.venv/bin/python"
NET_NAME=onionlab-net

export CHUTNEY_PATH="${CHUTNEY_PATH:-$LAB_A/.deps/chutney}"
export CHUTNEY_DATA_DIR="$RUN/net"
export CHUTNEY_LISTEN_ADDRESS=127.0.0.1
export CHUTNEY_TOR_SANDBOX=0

export APP_PORT=18080 TARGET_PORT=18081
export BRIDGE_ORPORT=19080 BRIDGE_PT_PORT=19081
DNS_STUB_IP=127.0.0.77
LEAK_DOMAIN=leaktest.onionlab.test
PLAIN_BIND_IP=127.0.9.1     # source address of the plain-Tor client (easy Wireshark filter)

declare -A SOCKS=([plain]=19060 [obfs4]=19070 [unauth]=19090)
declare -A CTL=([hs]=19051 [bridge]=19082 [plain]=19061 [obfs4]=19071 [unauth]=19091)
TEMPLATE_VARS='${INST_DIR} ${PT_BIN} ${APP_PORT} ${CTL_PORT} ${SOCKS_PORT} ${BRIDGE_ORPORT} ${BRIDGE_PT_PORT} ${BRIDGE_LINE}'

log() { printf '[%s] %s\n' "$(date +%T)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

inst_dir() { echo "$RUN/inst/$1"; }
require_running() { [[ -f $RUN/started ]] || die "lab is not running (scripts/start.sh first)"; }

need_tools() {
  local t missing=()
  for t in tor tor-gencert python3 git curl envsubst ss; do
    command -v "$t" >/dev/null 2>&1 || missing+=("$t")
  done
  PT_BIN="$(command -v lyrebird || command -v obfs4proxy || true)"
  [[ -n $PT_BIN ]] || missing+=("lyrebird|obfs4proxy")
  ((${#missing[@]} == 0)) || die "missing tools: ${missing[*]}  (sudo apt install tor lyrebird gettext-base iproute2 git curl python3-venv)"
  export PT_BIN
  export CHUTNEY_TOR="$(command -v tor)" CHUTNEY_TOR_GENCERT="$(command -v tor-gencert)"
  TOR_BIN="$(command -v tor)"
}

bootstrap_deps() {
  if [[ ! -x $CHUTNEY_PATH/chutney ]]; then
    mkdir -p "$(dirname "$CHUTNEY_PATH")"
    git clone --depth 1 https://gitlab.torproject.org/tpo/core/chutney.git "$CHUTNEY_PATH"
  fi
  [[ -x $PY ]] || python3 -m venv "$LAB_A/.venv"
  "$PY" -c 'import flask, stem, cryptography' 2>/dev/null \
    || "$LAB_A/.venv/bin/pip" install -q flask stem cryptography
}

chutney_cmd() { (cd "$CHUTNEY_PATH" && ./chutney "$@"); }

client_torrc() {
  local f
  for f in "$RUN"/net/nodes/*c/torrc; do [[ -f $f ]] && { echo "$f"; return 0; }; done
  return 1
}

torrc_port() { awk -v k="$2" 'tolower($1)==tolower(k){n=split($2,a,":"); print a[n]; exit}' "$1"; }

# Network-wide settings (private DirAuthority list, Testing* knobs) inherited from the Chutney client.
make_base() {
  local ct
  ct="$(client_torrc)" || die "chutney client torrc not found"
  grep -Ei '^(DirAuthority|AlternateDirAuthority|AlternateBridgeAuthority|Testing[A-Za-z]+|DirAllowPrivateAddresses|AssumeReachable|ClientRejectInternalAddresses|ClientBootstrap[A-Za-z]*|PathsNeededToBuildCircuits|UseEntryGuards)[[:space:]]' "$ct" > "$RUN/base.torrc" || true
  grep -q '^DirAuthority' "$RUN/base.torrc" || die "no private DirAuthority lines found in $ct"
}

render() { # <template> <instance>
  INST_DIR="$(inst_dir "$2")" CTL_PORT="${CTL[$2]:-}" SOCKS_PORT="${SOCKS[$2]:-}" \
    BRIDGE_LINE="${BRIDGE_LINE:-}" envsubst "$TEMPLATE_VARS" < "$1"
}

start_instance() { # <name>   (extra torrc lines on stdin)
  local d; d="$(inst_dir "$1")"
  mkdir -p "$d/data"; chmod 700 "$d/data"
  {
    cat "$RUN/base.torrc"
    cat <<EOF
DataDirectory $d/data
PidFile $d/tor.pid
Log notice file $d/tor.log
CookieAuthentication 1
CookieAuthFile $d/data/control_auth_cookie
PublishServerDescriptor 0
EnforceDistinctSubnets 0
EOF
    cat
  } > "$d/torrc"
  : > "$d/tor.log"
  "$TOR_BIN" -f "$d/torrc" --verify-config >"$d/verify.log" 2>&1 || { cat "$d/verify.log" >&2; die "invalid torrc for $1"; }
  "$TOR_BIN" -f "$d/torrc" --RunAsDaemon 1
}

wait_bootstrap() { # <name> [timeout]
  local log="$RUN/inst/$1/tor.log" t="${2:-150}" i=0
  until grep -q 'Bootstrapped 100%' "$log" 2>/dev/null; do
    sleep 1
    if ((++i > t)); then tail -n 15 "$log" >&2 || true; die "$1 did not bootstrap within ${t}s"; fi
  done
}

stop_pid() { # <pidfile> [cmdline-regex]
  local f="$1" pat="${2:-}" pid i
  [[ -f $f ]] || return 0
  pid="$(<"$f")"
  if [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null; then
    if [[ -z $pat ]] || tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -Eq "$pat"; then
      kill "$pid" 2>/dev/null || true
      for i in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
    fi
  fi
  rm -f "$f"
}

start_target() { # tiny loopback HTTP origin used as the "destination website"
  if [[ -f $RUN/target.pid ]] && kill -0 "$(<"$RUN/target.pid")" 2>/dev/null; then return 0; fi
  mkdir -p "$RUN/target"
  echo "OnionLab loopback origin: reached through a Tor exit" > "$RUN/target/index.html"
  nohup python3 -m http.server "$TARGET_PORT" --bind 127.0.0.1 --directory "$RUN/target" >"$RUN/target.log" 2>&1 &
  echo $! > "$RUN/target.pid"
  sleep 1
}
stop_target() { stop_pid "$RUN/target.pid" 'http\.server'; }

lab_pids() {
  local f
  for f in "$RUN"/inst/*/tor.pid "$RUN"/net/nodes/*/pid "$RUN/app.pid" "$RUN/target.pid"; do
    [[ -f $f ]] && tr -d '[:space:]' < "$f" && echo
  done
}

# Fail if any lab process owns a socket that is not loopback-only.
check_isolation() {
  local re out
  re="$(lab_pids | grep -E '^[0-9]+$' | paste -sd'|' -)"
  [[ -n $re ]] || { log "no lab pids found"; return 1; }
  out="$(ss -H -tunap 2>/dev/null | awk -v pids="$re" '
    $0 ~ ("pid=(" pids ")[,)]") {
      l = $5; p = $6
      lok = (l ~ /^127\./ || l ~ /^\[::1\]/ || l ~ /^::1/)
      pok = (p ~ /^127\./ || p ~ /^\[::1\]/ || p ~ /^::1/ || p ~ /^(\*|0\.0\.0\.0|\[::\]):(\*|0)$/)
      if (!lok || !pok) print
    }')"
  if [[ -n $out ]]; then printf '%s\n' "$out" >&2; return 1; fi
  return 0
}
