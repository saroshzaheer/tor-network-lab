#!/usr/bin/env bash
# Post-configure hardening of Chutney-generated torrcs (run between `chutney configure` and `start`).
#  * every listener rewritten/asserted to 127.0.0.1
#  * exits may only exit to 127.0.0.0/8 (nothing can leave the host); all other nodes exit nowhere
#  * exits resolve DNS through a dedicated loopback resolver (used by scripts/dns_leak_demo.sh)
#  * relays/authorities publish descriptors to the private v3 authorities only
#    (`PublishServerDescriptor v3`; value 0 would stop them reaching the private consensus)
set -Eeuo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/lib.sh"
shopt -s nullglob

resolv="$RUN/exit_resolv.conf"
echo "nameserver $DNS_STUB_IP" > "$resolv"
count=0

for dir in "$RUN"/net/nodes/*/; do
  t="${dir}torrc"
  [[ -f $t ]] || continue
  name="$(basename "$dir")"
  tag="${name: -1}"

  sed -i -E '/^(ExitPolicy|ExitPolicyRejectPrivate|ExitPolicyRejectLocalInterfaces|ExitRelay|IPv6Exit|PublishServerDescriptor)[[:space:]]/Id' "$t"
  sed -i -E 's/^(ORPort|DirPort|ControlPort|SocksPort|ExtORPort)[[:space:]]+([1-9][0-9]*)(.*)$/\1 127.0.0.1:\2\3/I' "$t"

  bad="$(grep -Ei '^(ORPort|DirPort|ControlPort|SocksPort|ExtORPort|TransPort|DNSPort)[[:space:]]' "$t" \
         | grep -Evi '(127\.0\.0\.1|\[::1\]|[[:space:]](0|auto)([[:space:]]|$))' || true)"
  [[ -z $bad ]] || die "non-loopback listener in $t: $bad"

  {
    echo "# --- onionlab hardening ---"
    case "$tag" in
      e)
        cat <<EOF
PublishServerDescriptor v3
ExitRelay 1
ExitPolicyRejectPrivate 0
ExitPolicyRejectLocalInterfaces 0
ExitPolicy accept 127.0.0.0/8:*
ExitPolicy reject *:*
ServerDNSResolvConfFile $resolv
ServerDNSDetectHijacking 0
ServerDNSRandomizeCase 0
ServerDNSAllowBrokenConfig 1
EOF
        ;;
      a | r)
        printf 'PublishServerDescriptor v3\nExitRelay 0\nExitPolicy reject *:*\n'
        ;;
    esac
  } >> "$t"
  count=$((count + 1))
done

((count > 0)) || die "no node torrcs found under $RUN/net/nodes (did chutney configure run?)"
log "hardened $count node torrcs (loopback-only listeners, loopback-only exits)"
