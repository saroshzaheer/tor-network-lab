"""Guard Monte Carlo: why Tor pins a guard.

Adversary controls a fraction of guard relays (f_guard) and exit relays (f_exit). A user is
  * ENTRY-EXPOSED  once any of their circuits used an adversary guard (it saw the user's IP), and
  * DEANONYMISED   once one circuit had an adversary guard AND an adversary exit (end-to-end linking).

Strategies (circuits_per_day circuits each day, `days` days, `users` simulated users):
  random      fresh random guard for every circuit (what OnionSim did before --guard-mode sticky)
  sticky-1    one guard pinned for `rotation_days`
  sticky-3    three guards pinned for `rotation_days`, circuits spread across them

Pure numpy; deterministic for a given seed.  CLI:  python -m attacker.guardsim --f-guard 0.05
"""
from __future__ import annotations

import argparse
import json
from typing import Any, Dict, List, Optional, Sequence

import numpy as np

STRATEGIES = ("random", "sticky-1", "sticky-3")


def _validate(f_guard: float, f_exit: float, users: int, days: int, cpd: int, rot: int) -> None:
    if not (0.0 <= f_guard <= 1.0 and 0.0 <= f_exit <= 1.0):
        raise ValueError("f_guard and f_exit must be within 0..1")
    if not (100 <= users <= 200_000):
        raise ValueError("users must be 100..200000")
    if not (1 <= days <= 3650 and 1 <= cpd <= 1000 and 1 <= rot <= 3650):
        raise ValueError("days 1..3650, circuits_per_day 1..1000, rotation_days 1..3650")


def simulate_strategy(strategy: str, *, f_guard: float, f_exit: float, users: int, days: int,
                      circuits_per_day: int, rotation_days: int, rng: np.random.Generator) -> Dict[str, np.ndarray]:
    """Return cumulative fractions (per day) of entry-exposed and deanonymised users."""
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}")
    exposed = np.zeros(users, dtype=bool)
    deanon = np.zeros(users, dtype=bool)
    exp_curve, deanon_curve = np.zeros(days), np.zeros(days)
    k = {"random": 0, "sticky-1": 1, "sticky-3": 3}[strategy]
    mal_share = np.zeros(users)  # share of the user's pinned guards that are adversarial
    for day in range(days):
        if strategy == "random":
            p_guard = f_guard
            n_exposed = rng.binomial(circuits_per_day, p_guard, size=users)
            n_dean = rng.binomial(circuits_per_day, p_guard * f_exit, size=users)
            exposed |= n_exposed > 0
            deanon |= n_dean > 0
        else:
            if day % rotation_days == 0:
                mal_share = rng.binomial(k, f_guard, size=users) / k
            n_exposed = rng.binomial(circuits_per_day, mal_share)
            n_dean = rng.binomial(circuits_per_day, mal_share * f_exit)
            exposed |= n_exposed > 0
            deanon |= n_dean > 0
        exp_curve[day], deanon_curve[day] = exposed.mean(), deanon.mean()
    return {"exposed": exp_curve, "deanonymised": deanon_curve}


def analytic_random(f_guard: float, f_exit: float, circuits_per_day: int, days: int) -> Dict[str, List[float]]:
    d = np.arange(1, days + 1) * circuits_per_day
    return {"exposed": (1 - (1 - f_guard) ** d).tolist(), "deanonymised": (1 - (1 - f_guard * f_exit) ** d).tolist()}


def run(f_guard: float = 0.05, f_exit: float = 0.05, users: int = 20_000, days: int = 365,
        circuits_per_day: int = 10, rotation_days: int = 120, seed: int = 1,
        strategies: Sequence[str] = STRATEGIES, points: int = 60) -> Dict[str, Any]:
    _validate(f_guard, f_exit, users, days, circuits_per_day, rotation_days)
    rng = np.random.default_rng(seed)
    idx = np.unique(np.linspace(0, days - 1, min(points, days)).astype(int))
    out: Dict[str, Any] = {"params": {"f_guard": f_guard, "f_exit": f_exit, "users": users, "days": days,
                                      "circuits_per_day": circuits_per_day, "rotation_days": rotation_days,
                                      "seed": seed},
                           "days": (idx + 1).tolist(), "curves": {}, "final": {}}
    for s in strategies:
        c = simulate_strategy(s, f_guard=f_guard, f_exit=f_exit, users=users, days=days,
                              circuits_per_day=circuits_per_day, rotation_days=rotation_days, rng=rng)
        out["curves"][s] = {k: np.round(v[idx], 5).tolist() for k, v in c.items()}
        out["final"][s] = {k: round(float(v[-1]), 5) for k, v in c.items()}
    an = analytic_random(f_guard, f_exit, circuits_per_day, days)
    out["analytic_random"] = {k: [round(v[i], 5) for i in idx] for k, v in an.items()}
    out["headline"] = {
        "random_deanonymised": out["final"].get("random", {}).get("deanonymised"),
        "sticky1_deanonymised": out["final"].get("sticky-1", {}).get("deanonymised"),
        "sticky1_exposure_bound": round(1 - (1 - f_guard) ** -(-days // rotation_days), 5),
    }
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Guard-pinning Monte Carlo")
    ap.add_argument("--f-guard", type=float, default=0.05)
    ap.add_argument("--f-exit", type=float, default=0.05)
    ap.add_argument("--users", type=int, default=20_000)
    ap.add_argument("--days", type=int, default=365)
    ap.add_argument("--circuits-per-day", type=int, default=10)
    ap.add_argument("--rotation-days", type=int, default=120)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = run(a.f_guard, a.f_exit, a.users, a.days, a.circuits_per_day, a.rotation_days, a.seed)
    if a.json:
        print(json.dumps(res))
        return 0
    print(f"adversary: {a.f_guard:.0%} of guards, {a.f_exit:.0%} of exits; {a.days} days x {a.circuits_per_day} circuits/day")
    for s, f in res["final"].items():
        print(f"  {s:9s} entry-exposed {f['exposed']:7.1%}   deanonymised {f['deanonymised']:7.1%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
