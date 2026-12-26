"""Measured (not modelled) end-to-end timing attack against the running OnionSim network.

Runs the real pipeline for each shaping configuration in turn: set `<run-dir>/shaping.cfg` (applied live by every
client and exit), sniff loopback with one AF_PACKET socket (capture points A = client<->guard, B = exit<->web),
correlate flows with lagged Pearson, and score against the clients' own ground-truth logs.

Needs root / CAP_NET_RAW and a network started with `scripts/run_all.py --clients N` (N >= 5 recommended).
"""
from __future__ import annotations

import glob
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from attacker.capture import LiveCapture
from attacker.score import build_truth, score_capture

DEFAULT_CONFIGS: Tuple[Tuple[str, str], ...] = (
    ("no defence", "off"),
    ("pad 50% + delay 100 ms", "pad=0.5,cover=0,delay=100"),
    ("pad 100% + cover + delay 300 ms", "pad=1,cover=60,delay=300"),
)


def _wilson(k: float, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n <= 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)


def measure(run_dir: str | Path, seconds: float = 20.0, configs: Sequence[Tuple[str, str]] = DEFAULT_CONFIGS,
            settle: float = 2.5, repeats: int = 1, progress: Any = None) -> Dict[str, Any]:
    """Real timing-correlation attack: capture lo, correlate entry and exit flows, score against client truth.

    ``repeats`` interleaves rounds (config A, B, C, A, B, C, ...) so slow drift in background load hits every
    configuration equally; results report the pooled accuracy with a 95% Wilson interval and per-round values."""
    import os
    run = Path(run_dir)
    cfg_file = run / "shaping.cfg"
    logs = [Path(p) for p in sorted(glob.glob(str(run / "truth" / "*.jsonl")))]
    if not logs:
        raise RuntimeError("no client truth logs: start the network with --clients N (N>=5)")
    original = cfg_file.read_text() if cfg_file.is_file() else "off"
    raw: Dict[str, List[Dict[str, Any]]] = {label: [] for label, _ in configs}
    total, done = repeats * len(configs), 0
    try:
        for _ in range(repeats):
            for label, cfg in configs:
                cfg_file.write_text(cfg)
                time.sleep(settle)
                cap = LiveCapture().start()
                try:
                    time.sleep(seconds)
                finally:
                    cap.stop()
                doc = score_capture(cap, build_truth(cap.events, logs))
                s, b = doc["summary"], doc["bandwidth"]
                raw[label].append({"n_clients": s["n_clients"], "n_flows": s["n_flows"], "top1": s["top1_accuracy"], "top3": s["top3_accuracy"],
                                   "baseline": s["random_baseline"], "bytes_a_down": b["a_down_bytes"], "bytes_b_down": b["b_down_bytes"],
                                   "amplification": b["amplification"]})
                done += 1
                if progress:
                    progress(done / total, f"{label} round {len(raw[label])}/{repeats}")
    finally:
        cfg_file.write_text(original)
    rows: List[Dict[str, Any]] = []
    for label, cfg in configs:
        rs = raw[label]
        n = sum(r["n_flows"] for r in rs)
        k1 = sum(r["top1"] * r["n_flows"] for r in rs)
        k3 = sum(r["top3"] * r["n_flows"] for r in rs)
        top1, top3 = (k1 / n if n else 0.0), (k3 / n if n else 0.0)
        base = sum(r["baseline"] * r["n_flows"] for r in rs) / n if n else 0.0
        rows.append({"label": label, "shaping": cfg, "n_clients": max((r["n_clients"] for r in rs), default=0), "n_flows": n,
                     "top1": round(top1, 4), "top3": round(top3, 4), "top1_ci95": _wilson(k1, n), "top3_ci95": _wilson(k3, n),
                     "baseline": round(base, 4), "lift": round(top1 / base, 2) if base else 0.0, "rounds": [r["top1"] for r in rs],
                     "bytes_a_down": sum(r["bytes_a_down"] for r in rs), "bytes_b_down": sum(r["bytes_b_down"] for r in rs),
                     "amplification": round(sum(r["amplification"] for r in rs) / max(1, len(rs)), 4), "seconds": seconds * len(rs)})
    for r in rows:
        r["bandwidth_overhead"] = round(r["bytes_a_down"] / max(1, r["bytes_b_down"]) / max(1e-9, rows[0]["amplification"]) - 1, 3)
    return {"source": "measured", "method": "AF_PACKET capture on lo, lagged Pearson correlation, ground-truth scoring",
            "repeats": repeats, "geo": os.environ.get("ONIONSIM_GEO", "off"), "results": rows}


if __name__ == "__main__":
    import argparse
    import json
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", default="run")
    ap.add_argument("--seconds", type=float, default=20)
    a = ap.parse_args()
    print(json.dumps(measure(a.run_dir, a.seconds), indent=1))
