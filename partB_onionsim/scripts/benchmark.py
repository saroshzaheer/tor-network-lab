#!/usr/bin/env python3
"""Circuit-setup and transfer latency across Direct, 3-hop, 6-hop and Defence-On modes.

    python scripts/benchmark.py --repeats 20 --size-kb 250
    python scripts/benchmark.py --modes direct 3hop --attach run   # reuse a running network

Each OnionSim mode runs a fresh network (so exit-side shaping is really on/off) and a fresh
client per repetition. Direct is a plain loopback HTTP GET. "Circuit setup" = guard->middle->exit
build (3-hop) or descriptor fetch + introduce + rendezvous = the 6-relay onion path (6-hop).
"""
from __future__ import annotations

import argparse
import asyncio
import http.client
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_all import AUTH, ROOT, WEB, Network  # noqa: E402

DEFENCE_CFG = "pad=0.5,cover=50,delay=100"
MODES = ("direct", "3hop", "6hop", "defence")
LABELS = {"direct": "Direct", "3hop": "3-hop", "6hop": "6-hop (onion)", "defence": "Defence-On (3-hop)"}
BENCH_IP = "127.0.3.1"


def summarize(values: Sequence[float]) -> Dict[str, float]:
    if not values:
        return {"n": 0, "mean": 0.0, "median": 0.0, "p95": 0.0, "std": 0.0, "min": 0.0, "max": 0.0}
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]
    return {"n": len(values), "mean": statistics.fmean(values), "median": statistics.median(values), "p95": p95,
            "std": statistics.stdev(values) if len(values) > 1 else 0.0, "min": ordered[0], "max": ordered[-1]}


def fetch_direct(size_kb: int) -> dict:
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection(WEB[0], WEB[1], timeout=30, source_address=(BENCH_IP, 0))
    try:
        conn.connect()
        t1 = time.perf_counter()
        conn.request("GET", f"/blob/{size_kb}")
        body = conn.getresponse().read()
        t2 = time.perf_counter()
    finally:
        conn.close()
    return {"circuit_setup_ms": (t1 - t0) * 1000, "transfer_ms": (t2 - t1) * 1000, "bytes": len(body)}


async def fetch_onionsim(mode: str, size_kb: int, authority_key: Path, onion: Optional[str]) -> dict:
    """One fresh client: bootstrap, build circuit(s) (timed), download a blob (timed)."""
    from onionsim.client import OnionClient, load_authority_pub
    client = OnionClient(BENCH_IP, load_authority_pub(None, authority_key), directory=(AUTH[0], AUTH[1]))
    await client.bootstrap()
    try:
        t0 = time.perf_counter()
        if mode == "6hop":  # descriptor fetch + introduction + rendezvous: client and service halves, 6 relays
            conn = await client.connect_onion(str(onion))
            t1 = time.perf_counter()
            resp = await conn.request("GET", f"/blob/{size_kb}")
            await conn.close()
        else:  # guard -> middle -> exit
            await client.ordinary_circuit()
            t1 = time.perf_counter()
            resp = await client.fetch(f"http://{WEB[0]}:{WEB[1]}/blob/{size_kb}")
        t2 = time.perf_counter()
    finally:
        await client.shutdown()
    if resp.status != 200 or len(resp.body) != size_kb * 1024:
        raise RuntimeError(f"bad response: status {resp.status}, {len(resp.body)} bytes")
    return {"circuit_setup_ms": (t1 - t0) * 1000, "transfer_ms": (t2 - t1) * 1000, "bytes": len(resp.body)}


def measure(mode: str, repeats: int, size_kb: int = 100, shaping: str = DEFENCE_CFG, attach: Optional[Path] = None,
            run_dir: Optional[Path] = None) -> dict:
    """Benchmark one mode on a fresh network (or an attached one); returns summaries + raw samples."""
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}")
    shape = shaping if mode == "defence" else "off"
    work = Path(attach or run_dir or tempfile.mkdtemp(prefix=f"onionsim-bench-{mode}-"))

    def collect(net: Optional[Network]) -> List[dict]:
        rows: List[dict] = []
        old = os.environ.get("ONIONSIM_SHAPING")
        os.environ["ONIONSIM_SHAPING"] = shape  # client-side shaping for this process (exits got it at start)
        os.environ.pop("ONIONSIM_SHAPING_FILE", None)
        try:
            for _ in range(repeats):
                try:
                    if mode == "direct":
                        rows.append(fetch_direct(size_kb))
                    else:
                        onion = (work / "onion_address.txt").read_text().strip() if mode == "6hop" else None
                        rows.append(asyncio.run(fetch_onionsim(mode, size_kb, work / "authority.key", onion)))
                except Exception as exc:  # a failed sample is data, not a crash
                    rows.append({"error": f"{type(exc).__name__}: {exc}"})
        finally:
            if old is None:
                os.environ.pop("ONIONSIM_SHAPING", None)
            else:
                os.environ["ONIONSIM_SHAPING"] = old
        return rows

    if attach:
        rows = collect(None)
    else:
        only = {"web"} if mode == "direct" else None
        with Network(work, clients=0, mode="onion" if mode == "6hop" else "ordinary", shaping=shape,
                     dashboard=False, only=only) as net:
            net.start_infra()
            rows = collect(net)
    good = [r for r in rows if "error" not in r]
    setup = [float(r["circuit_setup_ms"]) for r in good]
    transfer = [float(r["transfer_ms"]) for r in good]
    return {"mode": mode, "label": LABELS[mode], "repeats": repeats, "failures": len(rows) - len(good),
            "errors": sorted({r["error"] for r in rows if "error" in r})[:3], "size_kb": size_kb,
            "shaping": shape, "circuit_setup_ms": summarize(setup), "transfer_ms": summarize(transfer),
            "total_ms": summarize([a + b for a, b in zip(setup, transfer)]),
            "samples": {"circuit_setup_ms": setup, "transfer_ms": transfer}}


def print_table(results: List[dict]) -> None:
    print(f"\n{'mode':<20}{'n':>4}{'fail':>5}{'setup ms':>12}{'transfer ms':>14}{'total mean':>12}{'total p95':>11}")
    for r in results:
        print(f"{r['label']:<20}{r['total_ms']['n']:>4}{r['failures']:>5}"
              f"{r['circuit_setup_ms']['mean']:>12.1f}{r['transfer_ms']['mean']:>14.1f}"
              f"{r['total_ms']['mean']:>12.1f}{r['total_ms']['p95']:>11.1f}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="OnionSim latency benchmark")
    ap.add_argument("--modes", nargs="+", choices=MODES, default=list(MODES))
    ap.add_argument("--repeats", type=int, default=10)
    ap.add_argument("--size-kb", type=int, default=100, choices=(50, 100, 250, 500), help="blob size fetched")
    ap.add_argument("--defence-cfg", default=DEFENCE_CFG)
    ap.add_argument("--attach", type=Path, metavar="RUN_DIR", help="use an already running network started with this --run-dir")
    ap.add_argument("--out", type=Path, default=ROOT / "analysis" / "benchmark.json")
    args = ap.parse_args(argv)
    if args.attach and "defence" in args.modes:
        print("note: --attach applies shaping to the client only; exit-side shaping needs a restart", file=sys.stderr)
    results = []
    for mode in args.modes:
        print(f"[{mode}] {args.repeats} runs ...", flush=True)
        try:
            results.append(measure(mode, args.repeats, args.size_kb, args.defence_cfg, args.attach))
        except (RuntimeError, TimeoutError, OSError) as exc:
            print(f"error in {mode}: {exc}", file=sys.stderr)
            return 1
    print_table(results)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2))
    print(f"saved {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
