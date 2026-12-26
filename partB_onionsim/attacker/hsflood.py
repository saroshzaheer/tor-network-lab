"""Live onion-service flood vs proof-of-work, on the RUNNING OnionSim network.

Everything here is real traffic:
  * Flood bots (127.0.3.39) fetch the service descriptor from the HSDir, build real introduction circuits and send
    a stream of VALID INTRODUCE1 cells (sealed to the service key, pointing at a real rendezvous relay).  Each one
    makes the service build a 4-hop rendezvous circuit, which is the expensive part an attacker wants to trigger.
  * Legitimate users (127.0.3.36-38) open the onion service with the normal client (descriptor, rendezvous,
    introduction, e2e handshake) and GET /health.  Latency and success are timed end to end.  Like Tor clients,
    a user who failed retries with a higher proof-of-work effort.
  * The service limits concurrent rendezvous builds and keeps a bounded queue ordered by verified PoW effort
    (onion_service.PowConfig).  PoW is switched by writing run/pow.cfg; under pressure the service raises the
    suggested effort by one bit every 3 s (lowers it after 10 s of calm) and republishes its descriptor.
  * Bots that solve puzzles use ONE CPU core each (a separate process) and re-read the descriptor every 5 s,
    so they follow the effort up; their rate is bounded by real hashing.

Scenarios: baseline, flood (PoW off), flood (PoW on, bots don't solve), flood (PoW on, bots solve at the
suggested effort).  Service-side counters come from run/onion_stats.json written by the service itself.

    sudo python3 -m attacker.hsflood --run-dir run --seconds 30
"""
from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import json
import os
import random
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from onionsim import pow as powmod  # noqa: E402
from onionsim.cells import RelayCmd  # noqa: E402
from onionsim.client import (COOKIE_LEN, ClientCircuit, OnionClient, RelayInfo, load_authority_pub,  # noqa: E402
                             pack_introduce, seal_introduce)

LEGIT_IPS = ["127.0.3.36", "127.0.3.37", "127.0.3.38"]
BOT_IP = "127.0.3.39"
CONNECT_TIMEOUT = 20.0
Progress = Callable[[float, str], None]


def _read_stats(run_dir: Path) -> Dict[str, Any]:
    try:
        return json.loads((run_dir / "onion_stats.json").read_text())
    except (OSError, ValueError):
        return {}


def _delta(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, int]:
    keys = ("received", "served", "served_pow", "dropped", "dropped_worthy", "expired", "failed", "invalid_pow")
    return {k: int(b.get(k, 0)) - int(a.get(k, 0)) for k in keys}


async def set_pow(run_dir: Path, effort: int, workers: int, queue: int, adaptive: bool = True,
                  timeout: float = 25.0) -> Dict[str, Any]:
    """Write pow.cfg and wait until the service has applied it (and republished when the effort changed)."""
    before = _read_stats(run_dir)
    cfg = run_dir / "pow.cfg"
    tmp = cfg.with_suffix(".tmp")
    epoch = f"{time.time_ns()}"                       # fresh controller state for every scenario
    tmp.write_text(json.dumps({"effort": effort, "workers": workers, "queue": queue, "adaptive": adaptive, "epoch": epoch}))
    os.replace(tmp, cfg)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        await asyncio.sleep(0.5)
        st = _read_stats(run_dir)
        if st.get("epoch") == epoch and st.get("effort_now") == effort and st.get("queue_len", 1) == 0 and \
                st.get("descriptor_revision", 0) > before.get("descriptor_revision", 0):
            await asyncio.sleep(1.0)
            return st
    raise RuntimeError("onion service did not apply the PoW config (is it running with --pow-file? restart the lab)")


async def drain(run_dir: Path, timeout: float = 30.0) -> None:
    """Wait until the previous scenario's backlog has been served or expired."""
    end = time.monotonic() + timeout
    while time.monotonic() < end and (_read_stats(run_dir).get("queue_len", 0) or _read_stats(run_dir).get("busy", 0)):
        await asyncio.sleep(1.0)


class FloodBot:
    def __init__(self, auth_pub: bytes, addr: str, rate: float, solve: bool, seed: int) -> None:
        self.auth_pub, self.addr, self.rate, self.solve = auth_pub, addr, rate, solve
        self.rng = random.Random(seed)
        self.sent = self.hashes = self.circuit_failures = 0
        self.pool: Optional[concurrent.futures.ProcessPoolExecutor] = None

    async def run(self, until: float) -> None:
        oc = OnionClient(BOT_IP, self.auth_pub, rng=random.Random(self.rng.random()))
        await oc.bootstrap()
        desc = await oc.get_descriptor(self.addr)
        enc_pub = bytes.fromhex(desc["enc_key"])
        pow_desc = desc.get("pow") if self.solve else None
        seed = bytes.fromhex(pow_desc["seed"]) if pow_desc else b""
        effort = int(pow_desc["effort"]) if pow_desc else 0
        if pow_desc:
            self.pool = concurrent.futures.ProcessPoolExecutor(max_workers=1)   # the bot's single core
        points = [RelayInfo(str(p["nickname"]), bytes.fromhex(p["node_id"]), str(p["address"]), int(p["port"]),
                            bytes.fromhex(p["onion_key"]), frozenset()) for p in desc["intro_points"]]
        auths = [bytes.fromhex(p["auth_key"]) for p in desc["intro_points"]]
        circs: List[Optional[ClientCircuit]] = [None] * len(points)
        loop = asyncio.get_running_loop()
        nxt = time.monotonic()
        refetch = time.monotonic() + 5.0
        k = 0
        self.efforts: List[int] = [effort]
        try:
            while time.monotonic() < until:
                if pow_desc and time.monotonic() > refetch:       # a smart bot follows the suggested effort
                    refetch = time.monotonic() + 5.0
                    oc._descriptors.pop(self.addr, None)
                    try:
                        fresh = (await oc.get_descriptor(self.addr)).get("pow") or pow_desc
                        seed, effort = bytes.fromhex(fresh["seed"]), int(fresh["effort"])
                        self.efforts.append(effort)
                    except Exception:  # noqa: BLE001
                        pass
                i = k % len(points)
                k += 1
                if circs[i] is None or circs[i].closed:  # type: ignore[union-attr]
                    try:
                        (mid,) = oc.pick_relays(oc.non_exits(), 1, [oc.guard, points[i]])
                        circs[i] = await ClientCircuit(BOT_IP, "intro").build([oc.guard, mid, points[i]])
                    except Exception:  # noqa: BLE001 - keep flooding through other intro points
                        self.circuit_failures += 1
                        circs[i] = None
                        await asyncio.sleep(0.2)
                        continue
                (rp,) = oc.pick_relays(oc.non_exits(), 1, [])
                plain = pack_introduce(rp, os.urandom(COOKIE_LEN), os.urandom(32), [])
                body = seal_introduce(enc_pub, plain)
                if pow_desc and self.pool is not None:
                    body, h = await loop.run_in_executor(self.pool, powmod.attach, seed, effort, body)
                    self.hashes += h
                try:
                    await circs[i].send_relay(RelayCmd.INTRODUCE1, 0, auths[i] + body)  # type: ignore[union-attr]
                    self.sent += 1
                except Exception:  # noqa: BLE001
                    self.circuit_failures += 1
                    circs[i] = None
                if not pow_desc:
                    nxt += 1.0 / self.rate
                    await asyncio.sleep(max(0.0, nxt - time.monotonic()))
        finally:
            for c in circs:
                if c is not None:
                    await c.close()
            await oc.shutdown()
            if self.pool is not None:
                self.pool.shutdown(cancel_futures=True)


async def legit_user(ip: str, auth_pub: bytes, addr: str, until: float, seed: int, out: List[Dict[str, Any]]) -> None:
    rng = random.Random(seed)
    oc = OnionClient(ip, auth_pub, rng=random.Random(seed))
    await oc.bootstrap()
    boost = 0
    try:
        while time.monotonic() < until:
            oc.pow_boost = boost
            oc.last_pow = None
            oc._descriptors.pop(addr, None)                 # always follow the current suggested effort
            t0 = time.perf_counter()
            rec: Dict[str, Any] = {"t": time.time(), "user": ip, "boost": boost}
            conn = None
            try:
                conn = await asyncio.wait_for(oc.connect_onion(addr), CONNECT_TIMEOUT)
                resp = await asyncio.wait_for(conn.request("GET", "/health"), 10.0)
                rec.update(ok=resp.status == 200, ms=round((time.perf_counter() - t0) * 1000, 1))
                boost = max(0, boost - 1)
            except Exception as exc:  # noqa: BLE001 - every failure mode is a data point
                rec.update(ok=False, ms=round((time.perf_counter() - t0) * 1000, 1), error=type(exc).__name__)
                boost = min(boost + 2, 6)                  # like Tor: retry with more effort
            finally:
                if conn is not None:
                    try:
                        await conn.close()
                    except Exception:  # noqa: BLE001
                        pass
            rec["pow"] = oc.last_pow
            out.append(rec)
            await asyncio.sleep(rng.uniform(0.3, 1.0))
    finally:
        await oc.shutdown()


def _summary(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    ok = [r for r in rows if r["ok"]]
    lat = sorted(r["ms"] for r in ok)
    pw = [r["pow"]["solve_ms"] for r in rows if r.get("pow")]
    return {"attempts": len(rows), "success": len(ok), "success_rate": round(len(ok) / len(rows), 3) if rows else 0.0,
            "latency_ms_median": round(statistics.median(lat), 1) if lat else None,
            "latency_ms_p90": lat[int(len(lat) * .9)] if lat else None,
            "client_pow_ms_median": round(statistics.median(pw), 1) if pw else 0.0,
            "errors": {e: sum(1 for r in rows if r.get("error") == e) for e in sorted({r.get("error") for r in rows if r.get("error")})}}


SCENARIOS = [("baseline", "no attack", False, False, False),
             ("flood", "flood, PoW off", True, False, False),
             ("flood+pow", "flood, PoW on (bots don't solve)", True, True, False),
             ("flood+pow+solve", "flood, PoW on, bots solve (1 core each)", True, True, True)]


async def run(run_dir: Path, seconds: float = 45.0, effort: int = 12, bot_rate: float = 40.0, bots: int = 2,
              workers: int = 3, queue: int = 24, progress: Optional[Progress] = None) -> Dict[str, Any]:
    prog = progress or (lambda f, m: None)
    run_dir = Path(run_dir)
    auth_pub = load_authority_pub(None, run_dir / "authority.key")
    addr = (run_dir / "onion_address.txt").read_text().strip()
    if not _read_stats(run_dir):
        raise RuntimeError("onion service is not running with --stats-file (start the lab with the onion service)")
    results: List[Dict[str, Any]] = []
    t_start = time.time()
    try:
        for si, (key, label, flood, pow_on, solve) in enumerate(SCENARIOS):
            prog(si / len(SCENARIOS), f"{label}: configuring the service")
            await drain(run_dir)
            await set_pow(run_dir, effort if pow_on else 0, workers, queue)
            s0 = _read_stats(run_dir)
            until = time.monotonic() + seconds
            rows: List[Dict[str, Any]] = []
            bot_objs = [FloodBot(auth_pub, addr, bot_rate, solve, seed=si * 10 + b) for b in range(bots)] if flood else []
            tasks = [asyncio.create_task(b.run(until)) for b in bot_objs]
            if flood:
                await asyncio.sleep(3.0)                    # let the queue fill before users arrive
            prog((si + .2) / len(SCENARIOS), f"{label}: {len(LEGIT_IPS)} users + {len(bot_objs)} bots on the live network")
            tasks += [asyncio.create_task(legit_user(ip, auth_pub, addr, until, seed=si * 100 + j, out=rows))
                      for j, ip in enumerate(LEGIT_IPS)]
            timeline: List[Dict[str, Any]] = []

            async def sample() -> None:
                t_sc = time.monotonic()
                while time.monotonic() < until:
                    st = _read_stats(run_dir)
                    timeline.append({"t": round(time.monotonic() - t_sc, 1), "effort": st.get("effort_now", 0),
                                     "queue": st.get("queue_len", 0), "busy": st.get("busy", 0),
                                     "served": st.get("served", 0), "dropped": st.get("dropped", 0)})
                    await asyncio.sleep(1.0)
            tasks.append(asyncio.create_task(sample()))
            done = await asyncio.gather(*tasks, return_exceptions=True)
            errs = [f"{type(e).__name__}: {e}" for e in done if isinstance(e, BaseException)]
            s1 = _read_stats(run_dir)
            sent = sum(b.sent for b in bot_objs)
            results.append({"key": key, "label": label, "flood": flood, "pow_effort": effort if pow_on else 0, "bots_solve": solve,
                            "legit": _summary(rows), "service": _delta(s0, s1), "queue_wait_ms_p50": s1.get("wait_ms_p50"),
                            "bots": {"count": len(bot_objs), "intro_sent": sent, "intro_rate": round(sent / seconds, 1),
                                     "hashes": sum(b.hashes for b in bot_objs),
                                     "circuit_failures": sum(b.circuit_failures for b in bot_objs),
                                     "efforts_seen": sorted({e for b in bot_objs for e in getattr(b, "efforts", [])})},
                            "timeline": timeline, "effort_peak": max((x["effort"] for x in timeline), default=0),
                            "task_errors": errs[:5], "rows": rows})
            await asyncio.sleep(2.0)
    finally:
        await set_pow(run_dir, 0, 4, 48)
    prog(1.0, "done")
    return {"source": "measured", "method": "real INTRODUCE1 flood + real onion connections on the running network",
            "when": time.strftime("%Y-%m-%d %H:%M:%S"), "seconds_per_scenario": seconds, "effort": effort,
            "bot_rate_target": bot_rate, "bots": bots, "service_workers": workers, "service_queue": queue,
            "hashrate_per_core": round(powmod.measure_hashrate()), "elapsed_s": round(time.time() - t_start, 1),
            "results": results}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run-dir", type=Path, default=ROOT / "run")
    ap.add_argument("--seconds", type=float, default=45.0)
    ap.add_argument("--effort", type=int, default=12)
    ap.add_argument("--bot-rate", type=float, default=40.0)
    ap.add_argument("--bots", type=int, default=2)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--queue", type=int, default=24)
    ap.add_argument("--out", type=Path, default=ROOT / "analysis" / "measured_pow.json")
    ap.add_argument("--progress-file", type=Path)
    a = ap.parse_args()

    def prog(f: float, m: str) -> None:
        print(f"[{f * 100:5.1f}%] {m}", flush=True)
        if a.progress_file:
            a.progress_file.write_text(json.dumps({"progress": f, "msg": m}))
    res = asyncio.run(run(a.run_dir, a.seconds, a.effort, a.bot_rate, a.bots, a.workers, a.queue, prog))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(res, indent=1))
    for r in res["results"]:
        lg = r["legit"]
        print(f"{r['label']:<40} users ok {lg['success']}/{lg['attempts']}  median {lg['latency_ms_median']} ms  "
              f"bots {r['bots']['intro_rate']}/s  service {r['service']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
