"""Live Red-Team Arena / guard experiment on the RUNNING OnionSim network.

Simulated users (real OnionClient objects on 127.0.3.11..35) live through D "days".  Every day each user builds
C real circuits with the client's own Tor-like path selection (bandwidth-weighted, sticky or random guard),
fetches a page and closes the circuit.  The adversary controls a set of relays; what those relays saw is read
from their own key-log records (run/keylog.jsonl): a compromised guard sees the user's IP, a compromised exit
sees the destination.  A user is de-anonymised on the first circuit where both ends are compromised AND the
end-to-end timing correlation succeeds; the success rate is taken from this lab's measured timing attack
(analysis/measured_timing.json, top-1 without defence) unless given explicitly.

Days are compressed (a "day" is one round of circuits), so guard rotation (120 days) never triggers here.
"""
from __future__ import annotations

import asyncio
import json
import random
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from onionsim import keylog
from onionsim.client import BufferedIO, ClientCircuit, OnionClient, build_request, http_roundtrip, load_authority_pub

USER_BASE = 11
MAX_USERS = 25
WEB = "127.0.2.1:9001"


def measured_p_corr(analysis_dir: Path) -> Optional[float]:
    try:
        rows = json.loads((analysis_dir / "measured_timing.json").read_text())["results"]
        return float(rows[0]["top1"])
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return None


async def _one_circuit(client: OnionClient, sem: asyncio.Semaphore) -> Dict[str, Any]:
    async with sem:
        path = client.ordinary_path()
        circ = ClientCircuit(client.src_ip, "arena")
        t = time.time()
        try:
            await circ.build(path)
            stream = await circ.open_stream(WEB)
            await http_roundtrip(BufferedIO(stream), build_request("GET", WEB, "/health"), 30.0)
            await stream.close()
            ok = True
        except Exception as exc:  # a failed circuit (churn, timeouts) is part of reality; record it
            ok = False
            err = type(exc).__name__
        finally:
            await circ.close()
        return {"ip": client.src_ip, "circ_id": circ.circ_id, "guard_ip": path[0].address, "path": [r.nickname for r in path],
                "t": t, "ok": ok, **({} if ok else {"error": err})}


async def _run(run_dir: Path, compromised: Sequence[str], users: int, days: int, circuits_per_day: int, guard_mode: str,
               hops: int, seed: int, progress: Callable[[float, str], None]) -> List[List[Dict[str, Any]]]:
    pub = load_authority_pub(None, run_dir / "authority.key")
    gdir = run_dir / "arena" / f"guards-{guard_mode}-{seed}"
    gdir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    clients = [OnionClient(f"127.0.3.{USER_BASE + u}", pub, rng=random.Random(rng.random()), guard_mode=guard_mode,
                           guard_file=gdir / f"user{u}.json", hops=hops) for u in range(users)]
    for f in gdir.glob("*.json"):
        f.unlink()
    sem = asyncio.Semaphore(16)
    per_day: List[List[Dict[str, Any]]] = []
    for day in range(days):
        for c in clients:
            await c.bootstrap()  # fresh consensus every day: churned relays come and go
        res = await asyncio.gather(*[_one_circuit(c, sem) for c in clients for _ in range(circuits_per_day)])
        per_day.append(list(res))
        progress((day + 1) / days, f"day {day + 1}/{days}: {sum(r['ok'] for r in res)}/{len(res)} circuits ok")
    return per_day


def run(run_dir: Path, analysis_dir: Path, compromised: Sequence[str], users: int = 16, days: int = 20, circuits_per_day: int = 2,
        guard_mode: str = "sticky", hops: int = 3, p_corr: Optional[float] = None, seed: int = 1,
        progress: Callable[[float, str], None] = lambda p, m: None) -> Dict[str, Any]:
    if not 2 <= users <= MAX_USERS or not 1 <= days <= 60 or not 1 <= circuits_per_day <= 6:
        raise ValueError(f"users 2..{MAX_USERS}, days 1..60, circuits/day 1..6")
    if guard_mode not in ("sticky", "random"):
        raise ValueError("guard_mode must be sticky or random")
    bad = set(compromised)
    measured = measured_p_corr(analysis_dir)
    pc = p_corr if p_corr is not None else (measured if measured is not None else 1.0)
    t0 = time.time()
    per_day = asyncio.run(_run(run_dir, list(bad), users, days, circuits_per_day, guard_mode, hops, seed, progress))
    # attacker view, reconstructed from the compromised relays' own key-log records
    kl = keylog.index(run_dir / "keylog.jsonl", since=t0 - 5)
    rng = random.Random(seed ^ 0x5EED)
    deanon_day: Dict[str, int] = {}
    exposed_day: Dict[str, int] = {}
    seen_guards: Dict[str, set] = {}
    hits = observed = 0
    curve_d: List[float] = []
    curve_g: List[float] = []
    for day, circs in enumerate(per_day):
        for c in circs:
            if not c["ok"]:
                continue
            chain = keylog.chain(kl, c["guard_ip"], c["ip"], c["circ_id"], since=t0 - 5)
            names = [h["relay"] for h in chain]
            if len(names) != len(c["path"]):
                continue
            observed += 1
            seen_guards.setdefault(c["ip"], set()).add(names[0])
            if names[0] in bad:
                exposed_day.setdefault(c["ip"], day)
                if names[-1] in bad:
                    hits += 1
                    if c["ip"] not in deanon_day and rng.random() < pc:
                        deanon_day[c["ip"]] = day
        curve_d.append(sum(1 for d in deanon_day.values() if d <= day) / users)
        curve_g.append(sum(1 for d in exposed_day.values() if d <= day) / users)
    total = sum(len(c) for c in per_day)
    ok = sum(r["ok"] for c in per_day for r in c)
    return {"source": "measured", "mode": "live", "params": {"users": users, "days": days, "circuits_per_day": circuits_per_day,
            "guard_mode": guard_mode, "hops": hops, "compromised": sorted(bad), "p_corr": round(pc, 3),
            "p_corr_source": "given" if p_corr is not None else ("measured timing attack (top-1, no defence)" if measured is not None else "assumed 1.0")},
            "deanonymised": curve_d[-1] if curve_d else 0.0, "guard_exposed": curve_g[-1] if curve_g else 0.0,
            "curve": {"x": list(range(1, days + 1)), "deanonymised": curve_d, "guard_exposed": curve_g},
            "circuits": total, "circuits_ok": ok, "circuits_observed": observed, "both_ends_bad": hits,
            "distinct_guards_per_user": round(sum(len(s) for s in seen_guards.values()) / max(1, len(seen_guards)), 2),
            "elapsed_s": round(time.time() - t0, 1)}
