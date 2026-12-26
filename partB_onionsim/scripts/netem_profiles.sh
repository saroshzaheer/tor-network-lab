#!/usr/bin/env bash
# Switchable latency/jitter profiles on loopback using tc netem (Linux, needs root/sudo).
#
#   off         remove the qdisc (plain loopback)
#   regional    25 ms  +/- 5 ms    nearby-region links
#   global-hop  180 ms +/- 20 ms   Pakistan -> Germany -> Netherlands -> US style intercontinental links
#   custom D J [LOSS%]             e.g. custom 60ms 10ms 0.5%
#   status
#
# Delay is applied to every packet leaving `lo`, i.e. once per direction per overlay link. A
# 3-relay circuit therefore crosses ~4 delayed links each way. Jitter uses a normal
# distribution and may reorder packets, as real paths do.
# Env: NETEM_DEV (default lo).
set -Eeuo pipefail

DEV="${NETEM_DEV:-lo}"
usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }

cmd="${1:-status}"
[[ $cmd == -h || $cmd == --help ]] && usage 0
[[ $EUID -eq 0 ]] || exec sudo -E "$0" "$@"
command -v tc >/dev/null || { echo "tc not found (sudo apt install iproute2)" >&2; exit 1; }
modprobe sch_netem 2>/dev/null || true

apply() { # <delay> <jitter> [loss]
  local loss=()
  [[ -n ${3:-} ]] && loss=(loss "$3")
  tc qdisc replace dev "$DEV" root netem limit 100000 delay "$1" "$2" distribution normal "${loss[@]}" 2>/dev/null \
    || tc qdisc replace dev "$DEV" root netem limit 100000 delay "$1" "$2" "${loss[@]}" \
    || { echo "tc netem failed (missing sch_netem kernel module? try: sudo apt install linux-modules-extra-\$(uname -r))" >&2; exit 1; }
  echo "netem on $DEV: delay $1 jitter $2 ${3:+loss $3}"
}

case "$cmd" in
  off)        tc qdisc del dev "$DEV" root 2>/dev/null || true; echo "netem removed from $DEV" ;;
  regional)   apply 25ms 5ms ;;
  global-hop) apply 180ms 20ms ;;
  custom)
    [[ $# -ge 3 ]] || usage
    [[ $2 =~ ^[0-9]+(\.[0-9]+)?ms$ && $3 =~ ^[0-9]+(\.[0-9]+)?ms$ ]] || { echo "delay/jitter must look like 50ms" >&2; exit 1; }
    [[ -z ${4:-} || $4 =~ ^[0-9]+(\.[0-9]+)?%$ ]] || { echo "loss must look like 0.5%" >&2; exit 1; }
    apply "$2" "$3" "${4:-}" ;;
  status)     tc qdisc show dev "$DEV" ;;
  *)          usage ;;
esac
