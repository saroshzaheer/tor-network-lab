"""Single source of truth for the OnionSim address plan, relay geography and bandwidth.

Base plan (locked): R1-R8 127.0.1.1-8:8001-8008, Exit1-2 127.0.1.9-10:8009-8010.
Scale-out (``--relays``/``--exits`` in run_all): R9..R60 on 127.0.5.N:(8000+N), Exit3..Exit12 on 127.0.6.N:(8100+N).
Everything stays on loopback.

Geography and bandwidth are deterministic per relay name so that every process (relays, clients, dashboard,
attacker) agrees on them without talking to each other.  They are used by :mod:`onionsim.linkem` to delay and
rate-limit real sockets when ``ONIONSIM_GEO`` is set.
"""
from __future__ import annotations

import hashlib
import math
import os
from typing import Dict, List, Tuple

MAX_RELAYS, MAX_EXITS = 60, 12
BASE_RELAYS, BASE_EXITS = 8, 2

# Rough share of Tor relays per country (Tor Metrics order of magnitude, 2024-2026); used only to spread names.
COUNTRIES: List[Tuple[str, float]] = [("DE", .28), ("US", .18), ("NL", .10), ("FR", .09), ("FI", .05), ("SE", .05),
                                      ("CH", .05), ("GB", .05), ("CA", .04), ("SG", .04), ("JP", .03), ("PK", .04)]
REGION = {"DE": "eu", "NL": "eu", "FR": "eu", "FI": "eu", "SE": "eu", "CH": "eu", "GB": "eu", "US": "na", "CA": "na",
          "SG": "as", "JP": "as", "PK": "pk"}
# one-way propagation delay between regions in ms (half of typical RTTs between data centres)
ONE_WAY_MS: Dict[Tuple[str, str], float] = {
    ("pk", "pk"): 6, ("pk", "eu"): 70, ("pk", "na"): 125, ("pk", "as"): 45,
    ("eu", "eu"): 9, ("eu", "na"): 45, ("eu", "as"): 85, ("na", "na"): 18, ("na", "as"): 75, ("as", "as"): 25,
}
INTRA_COUNTRY_MS = 3.0
CLIENT_COUNTRY = os.environ.get("ONIONSIM_CLIENT_COUNTRY", "PK")
WEB_COUNTRY = os.environ.get("ONIONSIM_WEB_COUNTRY", "US")


def _h(tag: str, name: str) -> float:
    return int(hashlib.sha256(f"{tag}:{name}".encode()).hexdigest()[:12], 16) / float(1 << 48)


def relay_table(n: int = BASE_RELAYS) -> Dict[str, Tuple[str, int]]:
    if not 3 <= n <= MAX_RELAYS:
        raise ValueError(f"relay count must be 3..{MAX_RELAYS}")
    return {f"R{i}": ((f"127.0.1.{i}" if i <= BASE_RELAYS else f"127.0.5.{i}"), 8000 + i) for i in range(1, n + 1)}


def exit_table(n: int = BASE_EXITS) -> Dict[str, Tuple[str, int]]:
    if not 1 <= n <= MAX_EXITS:
        raise ValueError(f"exit count must be 1..{MAX_EXITS}")
    base = {"Exit1": ("127.0.1.9", 8009), "Exit2": ("127.0.1.10", 8010)}
    return {f"Exit{i}": base.get(f"Exit{i}", (f"127.0.6.{i}", 8100 + i)) for i in range(1, n + 1)}


ALL_RELAYS = relay_table(MAX_RELAYS)
ALL_EXITS = exit_table(MAX_EXITS)
FIXED: Dict[str, Tuple[str, int]] = {"Authority": ("127.0.0.10", 7000), "HSDir": ("127.0.0.11", 7001),
                                     "Web": ("127.0.2.1", 9001), "Onion": ("127.0.2.2", 9002), "Dashboard": ("127.0.4.1", 8080)}


def name_of_ip(ip: str) -> str:
    for table in (ALL_RELAYS, ALL_EXITS, FIXED):
        for name, (addr, _) in table.items():
            if addr == ip:
                return name
    if ip.startswith("127.0.3."):
        return f"Client{ip.rsplit('.', 1)[1]}"
    return ip


def is_relay_ip(ip: str) -> bool:
    return any(a == ip for a, _ in ALL_RELAYS.values())


def is_exit_ip(ip: str) -> bool:
    return any(a == ip for a, _ in ALL_EXITS.values())


def country_of(name: str) -> str:
    if name.startswith("Client") or name.startswith("127.0.3.") or name == "CLIENT":
        return CLIENT_COUNTRY
    if name in ("Web", "WEB", "Onion"):
        return WEB_COUNTRY
    if name in FIXED:
        return "DE"
    u, acc = _h("cc", name), 0.0
    for cc, w in COUNTRIES:
        acc += w
        if u < acc:
            return cc
    return COUNTRIES[-1][0]


def bandwidth_kbps(name: str) -> int:
    """Advertised bandwidth in KB/s: lognormal like real relays (median ~1.5 MB/s, long tail); exits a bit faster."""
    u1, u2 = max(_h("b1", name), 1e-9), _h("b2", name)
    z = math.sqrt(-2 * math.log(u1)) * math.cos(2 * math.pi * u2)
    med = 2200 if name.startswith("Exit") else 1500
    return int(min(40000, max(150, med * math.exp(0.9 * z))))


def one_way_ms(a: str, b: str) -> float:
    ca, cb = country_of(a), country_of(b)
    if ca == cb:
        return INTRA_COUNTRY_MS
    ra, rb = REGION.get(ca, "eu"), REGION.get(cb, "eu")
    return ONE_WAY_MS.get((ra, rb), ONE_WAY_MS.get((rb, ra), 60.0)) + 2.0


def describe(n_relays: int = BASE_RELAYS, n_exits: int = BASE_EXITS) -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    for kind, table in (("relay", relay_table(n_relays)), ("exit", exit_table(n_exits))):
        for name, (ip, port) in table.items():
            rows.append({"name": name, "ip": ip, "port": port, "kind": kind, "country": country_of(name),
                         "bandwidth_kbps": bandwidth_kbps(name)})
    return rows
