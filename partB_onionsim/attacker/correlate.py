"""Sliding-lag Pearson correlation between capture point B flows and point A clients.

For every flow b at B (exit->server connection, downstream = server->exit bytes)
and every candidate client a at A (guard->client downstream bytes):

    score[b][a] = max over lag in [-2 s, +2 s] of pearson(a[t], b[t + lag])

(evaluated over the flow's active span; the network-wide lag is estimated once from aggregate
traffic and each flow may deviate from it by lag_tolerance_s -- lag_tolerance_s=None gives the
free +-2 s per-flow search, which on loopback is dominated by coincidental matches) on 100 ms byte-count bins over a shared time axis. Candidates are ranked by
score; the top-ranked client is the attacker's guess for that flow.

CLI: python -m attacker.correlate capture.json.gz [--out corr.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

try:
    from .capture import DOWN, POINT_A, POINT_B, Collector, Event
except ImportError:  # executed as a script
    from capture import DOWN, POINT_A, POINT_B, Collector, Event  # type: ignore

BIN_S = 0.1
MAX_LAG_S = 2.0
MIN_FLOW_BYTES = 2048
MIN_OVERLAP_BINS = 20
MIN_WINDOW_BINS = 20
LAG_TOLERANCE_S = 0.1  # per-flow deviation allowed around the estimated network-wide lag (None = free +-2 s)


@dataclass
class CorrelationResult:
    a_keys: List[str]          # candidate clients (columns)
    b_keys: List[str]          # observed exit-side flows (rows)
    scores: np.ndarray         # shape (len(b_keys), len(a_keys)), best Pearson over lags
    lags_s: np.ndarray         # lag (seconds) achieving each score; b[t+lag] ~ a[t]
    bin_s: float
    max_lag_s: float
    a_series: np.ndarray       # (n_a, T) downstream bytes per bin
    b_series: np.ndarray       # (n_b, T)

    def ranking(self, b_index: int) -> List[Tuple[str, float, float]]:
        order = np.argsort(-self.scores[b_index], kind="stable")
        return [(self.a_keys[i], float(self.scores[b_index, i]), float(self.lags_s[b_index, i])) for i in order]

    def top1(self, b_index: int) -> Tuple[str, float]:
        i = int(np.argmax(self.scores[b_index]))
        return self.a_keys[i], float(self.scores[b_index, i])


def build_series(events: Iterable[Event], bin_s: float = BIN_S, min_flow_bytes: int = MIN_FLOW_BYTES
                 ) -> Tuple[List[str], np.ndarray, List[str], np.ndarray]:
    """Bin downstream bytes of both capture points on one common axis."""
    down = [e for e in events if e.direction == DOWN and e.point in (POINT_A, POINT_B)]
    if not down:
        return [], np.zeros((0, 0)), [], np.zeros((0, 0))
    bin_ns = int(bin_s * 1e9)
    t0 = min(e.t_ns for e in down)
    n_bins = (max(e.t_ns for e in down) - t0) // bin_ns + 1
    per_flow: Dict[Tuple[str, str], np.ndarray] = {}
    for e in down:
        row = per_flow.setdefault((e.point, e.key), np.zeros(n_bins))
        row[(e.t_ns - t0) // bin_ns] += e.nbytes
    a_items = sorted((k, v) for (p, k), v in per_flow.items() if p == POINT_A)
    b_items = sorted((k, v) for (p, k), v in per_flow.items() if p == POINT_B and v.sum() >= min_flow_bytes)
    a_keys, b_keys = [k for k, _ in a_items], [k for k, _ in b_items]
    a = np.vstack([v for _, v in a_items]) if a_items else np.zeros((0, n_bins))
    b = np.vstack([v for _, v in b_items]) if b_items else np.zeros((0, n_bins))
    return a_keys, a, b_keys, b


def _centered(x: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    c = x - x.mean(axis=1, keepdims=True)
    return c, np.sqrt((c * c).sum(axis=1))


def lagged_pearson(a: np.ndarray, b: np.ndarray, max_lag_bins: int, min_overlap: int = MIN_OVERLAP_BINS
                   ) -> Tuple[np.ndarray, np.ndarray]:
    """Return (best_score[b, a], best_lag_bins[b, a]) maximising Pearson r over lags."""
    n_a, n_b, T = a.shape[0], b.shape[0], a.shape[1]
    best = np.full((n_b, n_a), -1.0)
    best_lag = np.zeros((n_b, n_a), dtype=int)
    for lag in range(-max_lag_bins, max_lag_bins + 1):
        if T - abs(lag) < min_overlap:
            continue
        xa = a[:, :T - lag] if lag >= 0 else a[:, -lag:]
        xb = b[:, lag:] if lag >= 0 else b[:, :T + lag]
        ca, na = _centered(xa)
        cb, nb = _centered(xb)
        denom = nb[:, None] * na[None, :]
        r = np.divide(cb @ ca.T, denom, out=np.zeros_like(denom), where=denom > 1e-12)
        better = r > best
        best[better] = r[better]
        best_lag[better] = lag
    return best, best_lag


def global_lag(a: np.ndarray, b: np.ndarray, max_lag_bins: int) -> int:
    """Network-wide offset: the lag maximising Pearson between total A and total B traffic.
    Path delay is common to every flow, so one lag is estimated from the aggregate and each
    flow is then only allowed to deviate from it by a small tolerance."""
    best, best_lag = -2.0, 0
    sa, sb = a.sum(axis=0, keepdims=True), b.sum(axis=0, keepdims=True)
    for lag in range(-max_lag_bins, max_lag_bins + 1):
        T = sa.shape[1] - abs(lag)
        if T < MIN_OVERLAP_BINS:
            continue
        xa = sa[:, :T] if lag >= 0 else sa[:, -lag:]
        xb = sb[:, lag:] if lag >= 0 else sb[:, :T]
        (ca, na), (cb, nb) = _centered(xa), _centered(xb)
        r = float(cb[0] @ ca[0] / (na[0] * nb[0])) if na[0] > 1e-12 and nb[0] > 1e-12 else -2.0
        if r > best:
            best, best_lag = r, lag
    return best_lag


def windowed_pearson(a: np.ndarray, b: np.ndarray, max_lag_bins: int, min_bins: int = MIN_WINDOW_BINS,
                     center: int = 0, tol: Optional[int] = None) -> Tuple[np.ndarray, np.ndarray]:
    """Per-flow variant: correlate only over each B flow's active span (padded to min_bins),
    sliding the client series by up to +-max_lag_bins. Short flows are not drowned by the
    client's unrelated traffic elsewhere in the run."""
    n_a, n_b, T = a.shape[0], b.shape[0], a.shape[1]
    best = np.full((n_b, n_a), -1.0)
    best_lag = np.zeros((n_b, n_a), dtype=int)
    for bi in range(n_b):
        active = np.nonzero(b[bi])[0]
        s, e = int(active[0]), int(active[-1]) + 1
        if e - s < min_bins:
            mid = (s + e) // 2
            s, e = max(0, mid - min_bins // 2), min(T, mid + (min_bins + 1) // 2)
        cb, nb = _centered(b[bi:bi + 1, s:e])
        span = max_lag_bins if tol is None else tol
        for lag in range(max(-max_lag_bins, center - span), min(max_lag_bins, center + span) + 1):  # a[t] ~ b[t + lag]
            lo, hi = s - lag, e - lag
            if lo < 0 or hi > T:
                continue
            ca, na = _centered(a[:, lo:hi])
            denom = nb[0] * na
            r = np.divide(cb[0] @ ca.T, denom, out=np.zeros_like(denom), where=denom > 1e-12)
            better = r > best[bi]
            best[bi, better] = r[better]
            best_lag[bi, better] = lag
    return best, best_lag


def correlate(events: Iterable[Event], bin_s: float = BIN_S, max_lag_s: float = MAX_LAG_S,
              min_flow_bytes: int = MIN_FLOW_BYTES, windowed: bool = True,
              lag_tolerance_s: Optional[float] = LAG_TOLERANCE_S, min_window_bins: int = MIN_WINDOW_BINS) -> CorrelationResult:
    a_keys, a, b_keys, b = build_series(list(events), bin_s, min_flow_bytes)
    if not a_keys or not b_keys:
        empty = np.zeros((len(b_keys), len(a_keys)))
        return CorrelationResult(a_keys, b_keys, empty, empty.copy(), bin_s, max_lag_s, a, b)
    max_lag = int(round(max_lag_s / bin_s))
    if windowed:
        tol = None if lag_tolerance_s is None else int(round(lag_tolerance_s / bin_s))
        scores, lag_bins = windowed_pearson(a, b, max_lag, min_window_bins,
                                            global_lag(a, b, max_lag) if tol is not None else 0, tol)
    else:
        scores, lag_bins = lagged_pearson(a, b, max_lag)
    return CorrelationResult(a_keys, b_keys, scores, lag_bins * bin_s, bin_s, max_lag_s, a, b)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Timing-correlation attack on a saved capture")
    ap.add_argument("capture", type=Path)
    ap.add_argument("--bin", type=float, default=BIN_S, help="window seconds (default 0.1)")
    ap.add_argument("--max-lag", type=float, default=MAX_LAG_S)
    ap.add_argument("--lag-tolerance", type=float, default=LAG_TOLERANCE_S, help="seconds around the global lag; <0 = free")
    ap.add_argument("--min-flow-bytes", type=int, default=MIN_FLOW_BYTES)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    res = correlate(Collector.load(args.capture).events, args.bin, args.max_lag, args.min_flow_bytes,
                    lag_tolerance_s=None if args.lag_tolerance < 0 else args.lag_tolerance)
    rows = []
    for i, flow in enumerate(res.b_keys):
        top = res.ranking(i)[:3]
        rows.append({"flow": flow, "top": [{"client": c, "score": round(s, 4), "lag_s": round(l, 2)} for c, s, l in top]})
        print(f"{flow:>22} -> " + "  ".join(f"{c} r={s:.3f}" for c, s, _ in top))
    if args.out:
        args.out.write_text(json.dumps({"clients": res.a_keys, "flows": rows}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
