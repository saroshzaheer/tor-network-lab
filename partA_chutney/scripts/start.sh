#!/usr/bin/env bash
# One-command lab start: Chutney network -> v3 onion service (client auth) -> obfs4 bridge ->
# plain / obfs4 / unauthorized clients -> Flask drop box.
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

need_tools
[[ ! -f $RUN/started ]] || die "lab already running (scripts/stop.sh first)"
mkdir -p "$RUN/inst"
bootstrap_deps
trap 'log "start failed; rolling back"; "$LAB_A/scripts/stop.sh" >/dev/null 2>&1 || true' ERR

# 1. private Tor network
log "configuring Chutney network $NET_NAME"
ln -sfn "$LAB_A/network/$NET_NAME" "$CHUTNEY_PATH/networks/$NET_NAME"
rm -rf "$RUN/net"
chutney_cmd configure "networks/$NET_NAME"
"$LAB_A/network/harden.sh"
chutney_cmd start "networks/$NET_NAME"
chutney_cmd wait_for_bootstrap "networks/$NET_NAME"
make_base

# 2. onion service with x25519 client authorization
HS="$(inst_dir hs)"
mkdir -p "$HS/service/authorized_clients"; chmod 700 "$HS/service" "$HS/service/authorized_clients"
"$PY" "$LAB_A/onion_service/gen_client_keys.py" --install-to "$HS/service" >/dev/null
render "$LAB_A/onion_service/hs.torrc.tmpl" hs | start_instance hs
wait_bootstrap hs
for _ in $(seq 30); do [[ -s $HS/service/hostname ]] && break; sleep 1; done
[[ -s $HS/service/hostname ]] || die "onion hostname was not created"
ONION="$(tr -d '[:space:]' < "$HS/service/hostname")"
"$PY" "$LAB_A/onion_service/gen_client_keys.py" --onion "$ONION" >/dev/null

# 3. obfs4 bridge
render "$LAB_A/obfs4/bridge.torrc.tmpl" bridge | start_instance bridge
wait_bootstrap bridge
BD="$(inst_dir bridge)/data"
for _ in $(seq 30); do [[ -s $BD/fingerprint && -d $BD/pt_state ]] && break; sleep 1; done
BRIDGE_LINE=""
for _ in $(seq 20); do
  BRIDGE_LINE="$("$PY" "$LAB_A/obfs4/bridge_line.py" --data-dir "$BD" --port "$BRIDGE_PT_PORT" 2>/dev/null)" && break
  sleep 1
done
[[ -n $BRIDGE_LINE ]] || die "could not derive obfs4 bridge line from $BD"
export BRIDGE_LINE
echo "$BRIDGE_LINE" > "$RUN/bridge_line.txt"

# 4. clients: plain Tor (authorized), obfs4 (bridge), unauthorized (wrong key)
{
  render /dev/stdin plain <<'EOF'
SocksPort 127.0.0.1:${SOCKS_PORT}
ControlPort 127.0.0.1:${CTL_PORT}
EOF
  echo "OutboundBindAddress $PLAIN_BIND_IP"
  echo "ClientOnionAuthDir $LAB_A/onion_service/client_auth/authorized"
} | start_instance plain

render "$LAB_A/obfs4/client_obfs4.torrc.tmpl" obfs4 | start_instance obfs4

{
  render /dev/stdin unauth <<'EOF'
SocksPort 127.0.0.1:${SOCKS_PORT}
ControlPort 127.0.0.1:${CTL_PORT}
EOF
  echo "ClientOnionAuthDir $LAB_A/onion_service/client_auth/unauthorized"
} | start_instance unauth

for n in plain obfs4 unauth; do wait_bootstrap "$n"; done

# 5. drop box web app
nohup "$PY" "$LAB_A/onion_service/app.py" --host 127.0.0.1 --port "$APP_PORT" \
  --data-dir "$LAB_A/onion_service/drops" >"$RUN/app.log" 2>&1 &
echo $! > "$RUN/app.pid"
for _ in $(seq 20); do curl -fsS "http://127.0.0.1:$APP_PORT/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "http://127.0.0.1:$APP_PORT/health" >/dev/null || die "drop box did not start (see $RUN/app.log)"

echo "$ONION" > "$RUN/onion.txt"
touch "$RUN/started"
trap - ERR
cat <<EOF

OnionLab Part A is up (loopback only).
  onion service  : http://$ONION   (client auth required)
  authorized     : socks5h://127.0.0.1:${SOCKS[plain]}    plain Tor, source $PLAIN_BIND_IP
  obfs4 bridge   : socks5h://127.0.0.1:${SOCKS[obfs4]}    via 127.0.0.1:$BRIDGE_PT_PORT
  unauthorized   : socks5h://127.0.0.1:${SOCKS[unauth]}   must be refused
  chutney client : socks5h://127.0.0.1:$(torrc_port "$(client_torrc)" SocksPort)
Next: scripts/verify.sh
EOF
