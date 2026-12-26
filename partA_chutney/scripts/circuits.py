#!/usr/bin/env python3
"""Print built circuits (hop by hop) for one or more Tor ControlPorts via stem.

Usage: circuits.py --control label=port [label=port ...]
"""
from __future__ import annotations

import argparse
import sys

from stem import SocketError
from stem.connection import AuthenticationFailure
from stem.control import Controller


def hop_label(ctl: Controller, fp: str, nick: str | None) -> str:
    try:
        ns = ctl.get_network_status(fp, None)
    except Exception:  # bridges and hidden-service hops are not always in the consensus
        ns = None
    if ns is not None:
        return f"{ns.nickname}@{ns.address}:{ns.or_port}"
    return f"{nick or fp[:8]}@(not in consensus)"


def role(index: int, total: int, purpose: str) -> str:
    if index == 0:
        return "guard/bridge"
    if index == total - 1:
        return "exit" if purpose == "GENERAL" else "end/RP"
    return "middle"


def show(label: str, port: int) -> int:
    try:
        with Controller.from_port(address="127.0.0.1", port=port) as ctl:
            ctl.authenticate()
            built = [c for c in ctl.get_circuits() if c.status == "BUILT"]
            print(f"== {label} (ControlPort {port}): {len(built)} built circuit(s)")
            for circ in sorted(built, key=lambda c: int(c.id)):
                hops = [hop_label(ctl, fp, nick) for fp, nick in circ.path]
                chain = " -> ".join(f"{h} [{role(i, len(hops), circ.purpose)}]" for i, h in enumerate(hops))
                print(f"  circ {circ.id:>3} {circ.purpose:<18} client -> {chain}")
    except (SocketError, AuthenticationFailure) as exc:
        print(f"== {label} (ControlPort {port}): unavailable ({exc})", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--control", nargs="+", required=True, metavar="LABEL=PORT")
    args = ap.parse_args()
    rc = 0
    for item in args.control:
        label, _, port = item.partition("=")
        if not port.isdigit():
            ap.error(f"bad --control value {item!r}")
        rc |= show(label, int(port))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
