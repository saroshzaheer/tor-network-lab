"""Score the timing-correlation attack against ground truth and emit dashboard JSON.

Ground truth is NEVER visible to the attacker; it is joined afterwards from the client
`--truth-out` JSONL ({"event":"transfer","client","exit","kb","t_start","t_end",...}) by matching
exit address, time window and transfer size against the observed B flows (see build_truth).

Metrics (per set of evaluated B flows, N candidate clients):
  top1_accuracy        fraction of flows whose highest-scoring client is the true one
  random_baseline      1/N
  false_positive_rate  over all (flow, wrong-client) pairs: share scoring >= threshold
  true_positive_rate   over all (flow, true-client) pairs:  share scoring >= threshold

CLI: python -m attacker.score capture.json.gz --truth run/truth/clients.jsonl \
         --n-clients 20 --out analysis/attacker_results.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

import numpy as np

try:
    from .capture import DOWN, POINT_A, POINT_B, Collector
    from .correlate import BIN_S, LAG_TOLERANCE_S, MAX_LAG_S, MIN_FLOW_BYTES, CorrelationResult, correlate
except ImportError:  # executed as a script
    from capture import DOWN, POINT_A, POINT_B, Collector  # type: ignore
    from correlate import BIN_S, LAG_TOLERANCE_S, MAX_LAG_S, MIN_FLOW_BYTES, CorrelationResult, correlate  # type: ignore

DEFAULT_THRESHOLD = 0.5
TOP_K = 5


def load_jsonl(path: Path) -> List[dict]:
    rows: List[dict] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue  # tolerate a torn last line from a killed process
    return rows


def build_truth(events: Iterable, truth_logs: Iterable[Path], slack_s: float = 0.25,
                ambiguity_s: float = 0.02, max_overhead_bytes: int = 32768) -> Dict[str, str]:
    """Join B-side flows to clients via the clients' own ground-truth logs (scorer only).

    A client `transfer` record carries {client, exit "ip:port", kb, t_start, t_end}. A flow at
    capture B belongs to it if it leaves the same exit, starts inside [t_start, t_end] (+-slack),
    and carries kb*1024 .. kb*1024+overhead downstream bytes (HTTP headers / TLS). Flows with two
    equally plausible different clients (within ambiguity_s) are left unmatched, never guessed.
    """
    by_exit: Dict[str, List[dict]] = {}
    for path in truth_logs:
        for r in load_jsonl(Path(path)):
            if r.get("event") == "transfer" and r.get("ok") and r.get("exit"):
                by_exit.setdefault(str(r["exit"]).rsplit(":", 1)[0], []).append(r)
    flows: Dict[str, List[float]] = {}
    for e in events:
        if e.point == POINT_B and e.direction == DOWN:
            f = flows.setdefault(e.key, [e.t_ns / 1e9, 0])
            f[0] = min(f[0], e.t_ns / 1e9)
            f[1] += e.nbytes
    truth: Dict[str, str] = {}
    for key, (t0, nbytes) in flows.items():
        cands = []
        for r in by_exit.get(key.rsplit(":", 1)[0], []):
            body = int(r["kb"]) * 1024
            if body <= nbytes <= body + max_overhead_bytes and r["t_start"] - slack_s <= t0 <= r["t_end"] + slack_s:
                cands.append((abs(t0 - r["t_start"]), r["client"]))
        if not cands:
            continue
        cands.sort()
        if len(cands) > 1 and cands[1][1] != cands[0][1] and cands[1][0] - cands[0][0] < ambiguity_s:
            continue
        truth[key] = cands[0][1]
    return truth


def evaluate(corr: CorrelationResult, truth: Dict[str, str], n_clients: Optional[int] = None,
             threshold: float = DEFAULT_THRESHOLD) -> dict:
    n = n_clients or len(corr.a_keys)
    flows: List[dict] = []
    correct = top3 = fp = neg = tp = pos = 0
    rr_sum = 0.0
    for i, flow in enumerate(corr.b_keys):
        true_client = truth.get(flow)
        if true_client is None or true_client not in corr.a_keys:
            continue
        ranking = corr.ranking(i)
        names = [c for c, _, _ in ranking]
        rank = names.index(true_client) + 1
        correct += rank == 1
        top3 += rank <= 3
        rr_sum += 1.0 / rank
        for client, score, _ in ranking:
            if client == true_client:
                pos += 1
                tp += score >= threshold
            else:
                neg += 1
                fp += score >= threshold
        flows.append({"flow": flow, "truth": true_client, "predicted": names[0], "correct": rank == 1,
                      "rank_of_truth": rank,
                      "top": [{"client": c, "score": round(s, 4), "lag_s": round(l, 2)} for c, s, l in ranking[:TOP_K]]})
    m = len(flows)
    return {"n_clients": n, "n_flows": m, "n_unmatched_flows": len(corr.b_keys) - m,
            "top1_accuracy": correct / m if m else 0.0, "top3_accuracy": top3 / m if m else 0.0,
            "mrr": rr_sum / m if m else 0.0, "random_baseline": 1.0 / n if n else 0.0,
            "lift_over_random": (correct / m) * n if m else 0.0,
            "false_positive_rate": fp / neg if neg else 0.0, "true_positive_rate": tp / pos if pos else 0.0,
            "threshold": threshold, "flows": flows}


def bandwidth(events: Iterable) -> dict:
    a = sum(e.nbytes for e in events if e.point == POINT_A and e.direction == DOWN)
    b = sum(e.nbytes for e in events if e.point == POINT_B and e.direction == DOWN)
    return {"a_down_bytes": a, "b_down_bytes": b, "amplification": a / b if b else 0.0}


def score_capture(cap: Collector, truth: Dict[str, str], n_clients: Optional[int] = None,
                  threshold: float = DEFAULT_THRESHOLD, bin_s: float = BIN_S, max_lag_s: float = MAX_LAG_S,
                  min_flow_bytes: int = MIN_FLOW_BYTES, lag_tolerance_s: Optional[float] = LAG_TOLERANCE_S) -> dict:
    """Correlate, rank and score one capture; returns the dashboard JSON document."""
    corr = correlate(cap.events, bin_s, max_lag_s, min_flow_bytes, lag_tolerance_s=lag_tolerance_s)
    result = evaluate(corr, truth, n_clients, threshold)
    flows = result.pop("flows")
    return {"generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "params": {"bin_s": bin_s, "max_lag_s": max_lag_s, "min_flow_bytes": min_flow_bytes,
                       "lag_tolerance_s": lag_tolerance_s},
            "summary": result, "bandwidth": bandwidth(cap.events), "clients": corr.a_keys, "flows": flows}


def write_json(doc: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2))
    tmp.replace(path)  # atomic: dashboard never reads a half-written file


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Score the OnionSim timing-correlation attack")
    ap.add_argument("capture", type=Path)
    ap.add_argument("--truth", action="append", required=True, help="client --truth-out JSONL file(s); globs allowed")
    ap.add_argument("--n-clients", type=int)
    ap.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    ap.add_argument("--lag-tolerance", type=float, default=LAG_TOLERANCE_S, help="seconds around the global lag; <0 = free +-2 s")
    ap.add_argument("--out", type=Path, default=Path("analysis/attacker_results.json"))
    args = ap.parse_args(argv)
    logs = [Path(p) for pattern in args.truth for p in sorted(glob.glob(pattern))]
    if not logs:
        print("error: no truth logs matched", file=sys.stderr)
        return 1
    cap = Collector.load(args.capture)
    doc = score_capture(cap, build_truth(cap.events, logs), args.n_clients, args.threshold,
                        lag_tolerance_s=None if args.lag_tolerance < 0 else args.lag_tolerance)
    write_json(doc, args.out)
    s = doc["summary"]
    print(f"clients={s['n_clients']} flows={s['n_flows']} top1={s['top1_accuracy']:.1%} "
          f"baseline={s['random_baseline']:.1%} FPR={s['false_positive_rate']:.1%} -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
