#!/usr/bin/env bash
# Stop everything start.sh launched (by pid file only). `--clean` also deletes run/.
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

stop_pid "$RUN/app.pid" 'app\.py'
stop_target
for n in unauth obfs4 plain bridge hs; do
  stop_pid "$RUN/inst/$n/tor.pid" 'tor'
done
if [[ -d $RUN/net/nodes && -x $CHUTNEY_PATH/chutney ]]; then
  chutney_cmd stop "networks/$NET_NAME" >/dev/null 2>&1 || log "chutney stop reported an error (nodes may already be down)"
fi
rm -f "$RUN/started"
if [[ ${1:-} == "--clean" ]]; then
  rm -rf "$RUN"
  log "removed $RUN"
fi
log "lab stopped"
