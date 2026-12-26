"""Network models for path-selection experiments (arena, guard Monte Carlo at scale).

* ``lab_network()``  - the real 10-relay OnionSim consensus (R1-R8 guard/middle, Exit1-2), equal weights.
* ``large_network()``- a Tor-like network: log-normal relay bandwidth, ~20% exits, guard flag for the faster half
                       of the non-exits, per-day relay churn.  Selection is bandwidth-weighted, like Tor.

Pure numpy; no sockets.  The selection rules mirror ``OnionClient.ordinary_path`` (guard + N-2 distinct middles + exit).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Sequence

import numpy as np


@dataclass(frozen=True)
class Relay:
    name: str
    bw: float          # relative bandwidth weight (== attacker cost in 'points')
    guard: bool        # may be used as an entry guard
    exit: bool         # may be used as an exit
    country: str = "ZZ"


@dataclass
class Network:
    relays: List[Relay]
    kind: str

    @property
    def n(self) -> int:
        return len(self.relays)

    def idx(self, names: Sequence[str]) -> np.ndarray:
        known = {r.name: i for i, r in enumerate(self.relays)}
        missing = [n for n in names if n not in known]
        if missing:
            raise ValueError(f"unknown relays: {missing}")
        return np.array([known[n] for n in names], dtype=int)

    def total(self) -> float:
        return float(sum(r.bw for r in self.relays))

    def describe(self) -> dict:
        return {"kind": self.kind, "total_bw": round(self.total(), 1),
                "relays": [{"name": r.name, "bw": round(r.bw, 2), "guard": r.guard, "exit": r.exit, "country": r.country} for r in self.relays]}


def lab_network() -> Network:
    rs = [Relay(f"R{i}", 100.0, True, False) for i in range(1, 9)] + [Relay("Exit1", 100.0, False, True), Relay("Exit2", 100.0, False, True)]
    return Network(rs, "lab")


def large_network(n_relays: int = 60, exit_frac: float = 0.2, seed: int = 1, total_bw: float = 1000.0) -> Network:
    if not 12 <= n_relays <= 400:
        raise ValueError("n_relays must be 12..400")
    rng = np.random.default_rng(seed)
    bw = rng.lognormal(0.0, 1.0, n_relays)
    bw = np.sort(bw)[::-1] * (total_bw / bw.sum())
    n_exit = max(2, int(round(n_relays * exit_frac)))
    exit_ids = set(rng.choice(n_relays, n_exit, replace=False).tolist())
    non_exit = [i for i in range(n_relays) if i not in exit_ids]
    guard_ids = set(non_exit[: max(3, len(non_exit) // 2)])        # fastest half of the non-exits
    countries = ["DE", "NL", "US", "FR", "SE", "CH", "CA", "GB", "RO", "JP"]
    rs = [Relay(f"{'X' if i in exit_ids else 'G' if i in guard_ids else 'M'}{i + 1:03d}", float(bw[i]), i in guard_ids, i in exit_ids,
                countries[int(rng.integers(len(countries)))]) for i in range(n_relays)]
    return Network(rs, "large")


def make_network(kind: str = "lab", n_relays: int = 60, seed: int = 1) -> Network:
    if kind == "lab":
        return lab_network()
    if kind == "large":
        return large_network(n_relays, seed=seed)
    raise ValueError("network must be 'lab' or 'large'")


def weights(net: Network, role: str) -> np.ndarray:
    """Selection probability per relay for a role (guard / middle / exit), bandwidth weighted like Tor."""
    if role == "guard":
        w = np.array([r.bw if r.guard else 0.0 for r in net.relays])
    elif role == "exit":
        w = np.array([r.bw if r.exit else 0.0 for r in net.relays])
    elif role == "middle":
        w = np.array([r.bw if not r.exit else 0.0 for r in net.relays])
    else:
        raise ValueError(role)
    return w / w.sum()
