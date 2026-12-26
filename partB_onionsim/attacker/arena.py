"""Red-Team Arena: the attacker buys relays with a bandwidth budget, the defender configures the client.

Population simulation using the same path-selection rules as ``OnionClient.ordinary_path``:
sticky/random guards, guard churn, guard + (hops-2) bandwidth-weighted middles + exit.  Per circuit:

  guard bad & exit bad -> the adversary sees both ends: deanonymises the user with probability ``p_corr``
                          (an ASSUMPTION knob; end-to-end correlation is 90%+ in the literature, see attacker/realtime.py
                          for what OnionSim itself measures)
  exit bad, plain HTTP -> credentials / content read in the clear
  guard bad            -> learns the user's IP and that they use Tor, nothing else

Everything is vectorised numpy; 2000 users x 90 days finishes in well under a second.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from onionsim.netmodel import Network, make_network, weights

GUARD_MODES = ("random", "sticky-1", "sticky-3")


def cost(net: Network, names: Sequence[str]) -> float:
    return float(sum(net.relays[i].bw for i in net.idx(names)))


def greedy(net: Network, budget: float) -> List[str]:
    """Best static attack: maximise P(guard bad) x P(exit bad) under the budget (alternate pools by marginal gain)."""
    g = sorted((r for r in net.relays if r.guard), key=lambda r: -r.bw)
    e = sorted((r for r in net.relays if r.exit), key=lambda r: -r.bw)
    G, E = sum(r.bw for r in g), sum(r.bw for r in e)
    pick: List[str] = []
    bg = be = 0.0
    spent = 0.0
    while True:
        cand = []
        for pool, tot, cur, other, tag in ((g, G, bg, be, "g"), (e, E, be, bg, "e")):
            for r in pool:
                if r.name in pick or spent + r.bw > budget:
                    continue
                gain = ((cur + r.bw) / tot) * (other / (E if tag == "g" else G) + 1e-9) - (cur / tot) * (other / (E if tag == "g" else G) + 1e-9)
                cand.append((gain / r.bw, r, tag))
        if not cand:
            break
        _, r, tag = max(cand, key=lambda c: c[0])
        pick.append(r.name)
        spent += r.bw
        if tag == "g":
            bg += r.bw
        else:
            be += r.bw
    return pick


def play(net: Network, compromised: Sequence[str], users: int = 1500, days: int = 90, circuits_per_day: int = 6,
         guard_mode: str = "sticky-1", hops: int = 3, https_frac: float = 0.3, p_corr: float = 0.9,
         churn: float = 0.01, rotation_days: int = 120, seed: int = 1, points: int = 45) -> Dict[str, Any]:
    if guard_mode not in GUARD_MODES:
        raise ValueError(f"guard_mode must be one of {GUARD_MODES}")
    if not 3 <= hops <= 6:
        raise ValueError("hops must be 3..6")
    if not (0 <= https_frac <= 1 and 0 <= p_corr <= 1 and 0 <= churn <= 0.5):
        raise ValueError("https_frac/p_corr in 0..1, churn 0..0.5")
    if not (100 <= users <= 20000 and 7 <= days <= 730 and 1 <= circuits_per_day <= 50):
        raise ValueError("users 100..20000, days 7..730, circuits_per_day 1..50")
    rng = np.random.default_rng(seed)
    n = net.n
    bad = np.zeros(n, dtype=bool)
    if len(compromised):
        bad[net.idx(compromised)] = True
    wg, wm, we = weights(net, "guard"), weights(net, "middle"), weights(net, "exit")
    n_list = {"random": 0, "sticky-1": 1, "sticky-3": 3}[guard_mode]
    guards = rng.choice(n, (users, max(n_list, 1)), p=wg) if n_list else None
    if n_list == 3:  # distinct guards per user
        for u in range(users):
            guards[u] = rng.choice(n, 3, replace=False, p=wg) if (wg > 0).sum() >= 3 else guards[u]
    age = np.zeros(users, dtype=int)
    streak = np.zeros(users, dtype=int)
    cred_users = np.zeros(users, dtype=bool)
    deanon = np.zeros(users, dtype=bool)
    guard_seen = np.zeros(users, dtype=bool)
    cred_hits = 0
    circuits_total = 0
    circ_both = 0
    curve_d, curve_g, curve_c = [], [], []
    first_day = np.full(users, -1)
    for day in range(days):
        up = rng.random(n) >= churn                      # relay availability today
        if n_list:
            age += 1
            rot = age >= rotation_days
            if rot.any():
                guards[rot] = rng.choice(n, (int(rot.sum()), guards.shape[1]), p=wg)
                age[rot] = 0
            ok = up[guards]                              # first usable guard of the user's list
            first = np.where(ok.any(1), ok.argmax(1), -1)
            dead = first < 0
            streak = np.where(dead, streak + 1, 0)
            day_guard = guards[np.arange(users), np.maximum(first, 0)]
            if dead.any():                               # all guards down: borrow one for today only ...
                wu = wg * up / max((wg * up).sum(), 1e-12)
                day_guard = np.where(dead, rng.choice(n, users, p=wu), day_guard)
                lost = streak >= 14                      # ... and replace permanently after two weeks of outage
                if lost.any():
                    guards[lost, 0] = rng.choice(n, int(lost.sum()), p=wg)
                    streak[lost] = 0
        for _ in range(circuits_per_day):
            g = day_guard if n_list else rng.choice(n, users, p=wg)
            x = rng.choice(n, users, p=we)
            gb, xb = bad[g], bad[x]
            both = gb & xb
            circuits_total += users
            circ_both += int(both.sum())
            hit = both & (rng.random(users) < p_corr)
            newly = hit & ~deanon
            first_day[newly] = day
            deanon |= hit
            guard_seen |= gb
            cap = xb & (rng.random(users) >= https_frac)
            cred_hits += int(cap.sum())
            cred_users |= cap
        if day % max(1, days // points) == 0 or day == days - 1:
            curve_d.append(float(deanon.mean()))
            curve_g.append(float(guard_seen.mean()))
            curve_c.append(cred_hits)
    pg, px = float(wg[bad].sum()), float(we[bad].sum())
    return {
        "network": net.kind, "compromised": list(compromised), "cost": round(cost(net, compromised), 1),
        "params": {"users": users, "days": days, "circuits_per_day": circuits_per_day, "guard_mode": guard_mode, "hops": hops,
                   "https_frac": https_frac, "p_corr": p_corr, "churn": churn},
        "p_guard": round(pg, 4), "p_exit": round(px, 4), "p_circuit_both": round(pg * px, 5),
        "deanonymised": float(deanon.mean()), "guard_exposed": float(guard_seen.mean()),
        "plaintext_captures": cred_hits, "users_with_captures": float(cred_users.mean()), "circuits": circuits_total, "circuits_both": circ_both,
        "median_day_to_deanon": (float(np.median(first_day[first_day >= 0])) if (first_day >= 0).any() else None),
        "curve": {"x": [round(i * (days - 1) / max(1, len(curve_d) - 1)) for i in range(len(curve_d))],
                  "deanonymised": curve_d, "guard_exposed": curve_g, "captures": curve_c},
    }


def duel(net: Network, budget: float, **kw: Any) -> Dict[str, Any]:
    """Greedy attacker vs every defender configuration, for the 'what actually helps' table."""
    atk = greedy(net, budget)
    rows = []
    for mode in GUARD_MODES:
        for hops in (3, 6):
            r = play(net, atk, guard_mode=mode, hops=hops, **kw)
            rows.append({"guard_mode": mode, "hops": hops, "deanonymised": r["deanonymised"], "guard_exposed": r["guard_exposed"]})
    return {"attacker": atk, "cost": cost(net, atk), "rows": rows}
