"""Website-fingerprinting lab: can an eavesdropper at capture point A learn WHICH page a user opened?

The attacker never sees plaintext.  A trace is the sequence of (time, direction) of 512-byte cells on the
client<->guard link, exactly what attacker/capture.py observes at point A.  Features are CUMUL-style
(signed cumulative cell count sampled at fixed fractions) plus volume/timing, classified with k-NN
(numpy only).  Defences are applied to the traces and scored on accuracy vs bandwidth/latency overhead:

  none      baseline
  pad       proportional dummy cells (what shaping.py `pad=` does)
  delay     bounded random per-cell delay (shaping.py `delay=`)
  bucket    pad total cells up to the next power of two (reveals only the size bucket)
  tamaraw   constant-rate tunnel: fixed send slots per direction, dummy-filled, total padded to a multiple of L

Two trace sources:
  model  five generic web pages (Home, Login, News, Video, Search) built from resource sizes, loaded in
         waves with network jitter; cells = ceil(bytes / 498) like OnionSim DATA cells.  Instant, seeded.
  live   real cell traces recorded from the running OnionSim network (`--live`, see collect_live()).

    python -m attacker.fingerprint                 # model sweep table
    python -m attacker.fingerprint --live --run-dir run
"""
from __future__ import annotations

import argparse
import json
import math
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np

DATA_BYTES = 498  # OnionSim RELAY data bytes per cell
Trace = Tuple[np.ndarray, np.ndarray]  # (t seconds sorted, d in {+1 up, -1 down})

# page -> (html_kb, [resource_kb ...], wave_size, pacing_gap_s)
PAGES: Dict[str, Dict[str, Any]] = {
    "Home":   {"html": 18, "res": [22, 85, 30, 18, 45, 12, 26, 38], "wave": 4, "gap": 0.0},
    "Login":  {"html": 4,  "res": [22, 9, 6],                        "wave": 3, "gap": 0.0},
    "News":   {"html": 64, "res": [22, 140] + [28, 55, 21, 67, 34, 19, 48, 26, 61, 31, 23, 44], "wave": 5, "gap": 0.0},
    "Video":  {"html": 11, "res": [310] + [150] * 6,                 "wave": 1, "gap": 0.55},
    "Search": {"html": 14, "res": [7, 9, 6, 8],                      "wave": 1, "gap": 0.40},
}


def cells(nbytes: float) -> int:
    return max(1, int(math.ceil(nbytes / DATA_BYTES)))


# ------------------------------------------------------------------ trace model
def gen_trace(page: str, rng: np.random.Generator) -> Trace:
    spec = PAGES[page]
    rate = float(rng.lognormal(math.log(330), 0.25))           # downstream cells/s for this visit
    rtt = float(np.clip(rng.normal(0.14, 0.04), 0.05, 0.4))
    ts: List[float] = []
    ds: List[int] = []

    def up(t: float, n: int = 1) -> None:
        for i in range(n):
            ts.append(t + i * 0.002)
            ds.append(1)

    def down(t0: float, n: int) -> float:
        gaps = rng.exponential(1.0 / rate, size=n)
        times = t0 + np.cumsum(gaps)
        ts.extend(times.tolist())
        ds.extend([-1] * n)
        return float(times[-1])

    t = 0.0
    up(t, cells(rng.normal(420, 30)))
    t = down(t + rtt, cells(spec["html"] * 1024 * rng.lognormal(0, 0.15)))
    t += float(rng.uniform(0.03, 0.15))                         # parser delay
    res = list(spec["res"])
    rng.shuffle(res)
    wave = int(spec["wave"])
    for i in range(0, len(res), wave):
        batch = res[i:i + wave]
        for k, _kb in enumerate(batch):
            up(t + float(rng.uniform(0, 0.02)), 1)
        total = sum(cells(kb * 1024 * rng.lognormal(0, 0.10)) for kb in batch)
        t = down(t + rtt, total)
        t += float(rng.uniform(0.01, 0.1)) + float(spec["gap"]) * float(rng.uniform(0.7, 1.3))
    order = np.argsort(ts, kind="stable")
    return np.asarray(ts)[order], np.asarray(ds)[order]


# ------------------------------------------------------------------ defences
def d_none(tr: Trace, rng: np.random.Generator, **_: Any) -> Trace:
    return tr


def d_pad(tr: Trace, rng: np.random.Generator, pct: float = 50.0, **_: Any) -> Trace:
    t, d = tr
    n = int(round(len(t) * pct / 100.0))
    if n <= 0:
        return tr
    dt = rng.uniform(0, t[-1], size=n)
    dd = np.where(rng.random(n) < (d == -1).mean(), -1, 1)
    order = np.argsort(np.concatenate([t, dt]), kind="stable")
    return np.concatenate([t, dt])[order], np.concatenate([d, dd])[order]


def d_delay(tr: Trace, rng: np.random.Generator, max_ms: float = 100.0, **_: Any) -> Trace:
    t, d = tr
    out = t.copy()
    for direction in (1, -1):
        idx = np.where(d == direction)[0]
        prev = -1.0
        for i in idx:  # FIFO per direction: delay never reorders cells
            out[i] = max(t[i] + rng.uniform(0, max_ms / 1000.0), prev)
            prev = out[i]
    order = np.argsort(out, kind="stable")
    return out[order], d[order]


def d_bucket(tr: Trace, rng: np.random.Generator, **_: Any) -> Trace:
    t, d = tr
    n_down = int((d == -1).sum())
    target = 1 << max(1, int(math.ceil(math.log2(max(n_down, 2)))))
    extra = target - n_down
    if extra <= 0:
        return tr
    rate = n_down / max(t[-1] - t[0], 1e-3)
    tail = t[-1] + np.cumsum(rng.exponential(1.0 / max(rate, 1.0), size=extra))
    tt, dd = np.concatenate([t, tail]), np.concatenate([d, -np.ones(extra, dtype=int)])
    order = np.argsort(tt, kind="stable")
    return tt[order], dd[order]


def d_tamaraw(tr: Trace, rng: np.random.Generator, rate_down: float = 160.0, rate_up: float = 40.0,
              L: int = 100, **_: Any) -> Trace:
    t, d = tr
    out_t: List[float] = []
    out_d: List[int] = []
    for direction, rate in ((-1, rate_down), (1, rate_up)):
        real = t[d == direction]
        step, i, slot, sent = 1.0 / rate, 0, 0.0, 0
        while i < len(real) or sent % L != 0:
            now = slot * step
            if i < len(real) and real[i] <= now:
                i += 1
            out_t.append(now + float(rng.uniform(0, step * 0.1)))
            out_d.append(direction)
            sent += 1
            slot += 1
    order = np.argsort(out_t, kind="stable")
    return np.asarray(out_t)[order], np.asarray(out_d)[order]


DEFENCES: Dict[str, Tuple[Callable[..., Trace], Dict[str, Any], str]] = {
    "none": (d_none, {}, "No defence"),
    "pad-25": (d_pad, {"pct": 25.0}, "Proportional padding +25%"),
    "pad-100": (d_pad, {"pct": 100.0}, "Proportional padding +100%"),
    "delay-100": (d_delay, {"max_ms": 100.0}, "Random delay up to 100 ms"),
    "delay-400": (d_delay, {"max_ms": 400.0}, "Random delay up to 400 ms"),
    "bucket": (d_bucket, {}, "Pad to power-of-two size bucket"),
    "tamaraw-light": (d_tamaraw, {"rate_down": 400.0, "rate_up": 60.0, "L": 100}, "Constant-rate tunnel (400/60 cells/s)"),
    "tamaraw-heavy": (d_tamaraw, {"rate_down": 160.0, "rate_up": 40.0, "L": 400}, "Constant-rate tunnel (160/40 cells/s, L=400)"),
    "tamaraw-max": (d_tamaraw, {"rate_down": 320.0, "rate_up": 80.0, "L": 3200}, "Constant-rate tunnel, every page padded to 3200 cells"),
}


# ------------------------------------------------------------------ features + classifier
N_CUMUL = 40


def features(tr: Trace) -> np.ndarray:
    t, d = tr
    n = len(d)
    cum = np.cumsum(d)
    pos = np.linspace(0, n - 1, N_CUMUL)
    cumul = np.interp(pos, np.arange(n), cum)
    n_up, n_down = int((d == 1).sum()), int((d == -1).sum())
    dur = float(t[-1] - t[0]) if n > 1 else 0.0
    bins = np.histogram(t[d == -1] - t[0], bins=12, range=(0, max(dur, 1e-3)))[0] / max(n_down, 1)
    flips = int((np.diff(d) != 0).sum())
    return np.concatenate([cumul, [n_up, n_down, n, dur, flips], bins * 100.0])


def _standardise(train: np.ndarray, test: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    mu, sd = train.mean(0), train.std(0) + 1e-9
    return (train - mu) / sd, (test - mu) / sd


def knn_predict(xtr: np.ndarray, ytr: np.ndarray, xte: np.ndarray, k: int = 3) -> np.ndarray:
    xtr, xte = _standardise(xtr, xte)
    dist = ((xte[:, None, :] - xtr[None, :, :]) ** 2).sum(-1)
    nn = np.argsort(dist, axis=1)[:, :k]
    votes = ytr[nn]
    return np.array([np.bincount(v).argmax() for v in votes])


def mlp_predict(xtr: np.ndarray, ytr: np.ndarray, xte: np.ndarray, hidden: int = 48, epochs: int = 350,
                lr: float = 0.01, l2: float = 1e-3, seed: int = 0) -> np.ndarray:
    """Small neural attacker (1 hidden ReLU layer, softmax, Adam) in pure numpy: the 'learned' counterpart of kNN."""
    xtr, xte = _standardise(xtr, xte)
    n_cls, d = int(ytr.max()) + 1, xtr.shape[1]
    rng = np.random.default_rng(seed)
    w1, b1 = rng.normal(0, np.sqrt(2 / d), (d, hidden)), np.zeros(hidden)
    w2, b2 = rng.normal(0, np.sqrt(2 / hidden), (hidden, n_cls)), np.zeros(n_cls)
    params = [w1, b1, w2, b2]
    m = [np.zeros_like(p) for p in params]
    v = [np.zeros_like(p) for p in params]
    onehot = np.eye(n_cls)[ytr]
    for t in range(1, epochs + 1):
        h = np.maximum(0, xtr @ w1 + b1)
        z = h @ w2 + b2
        z -= z.max(1, keepdims=True)
        p = np.exp(z)
        p /= p.sum(1, keepdims=True)
        g = (p - onehot) / len(xtr)
        gw2, gb2 = h.T @ g + l2 * w2, g.sum(0)
        gh = (g @ w2.T) * (h > 0)
        gw1, gb1 = xtr.T @ gh + l2 * w1, gh.sum(0)
        for i, (par, gr) in enumerate(zip(params, [gw1, gb1, gw2, gb2])):
            m[i] = 0.9 * m[i] + 0.1 * gr
            v[i] = 0.999 * v[i] + 0.001 * gr * gr
            par -= lr * (m[i] / (1 - 0.9 ** t)) / (np.sqrt(v[i] / (1 - 0.999 ** t)) + 1e-8)
    return (np.maximum(0, xte @ w1 + b1) @ w2 + b2).argmax(1)


ATTACKERS = {"knn": knn_predict, "mlp": mlp_predict}


def cross_eval(x: np.ndarray, y: np.ndarray, n_cls: int, rng: np.random.Generator, repeats: int = 6,
               attacker: str = "knn") -> Tuple[float, np.ndarray]:
    predict = ATTACKERS[attacker]
    conf = np.zeros((n_cls, n_cls), dtype=int)
    correct = total = 0
    for _ in range(repeats):
        tr_idx, te_idx = [], []
        for c in range(n_cls):
            ids = rng.permutation(np.where(y == c)[0])
            h = len(ids) // 2
            tr_idx += ids[:h].tolist()
            te_idx += ids[h:].tolist()
        pred = predict(x[tr_idx], y[tr_idx], x[te_idx])
        for yt, yp in zip(y[te_idx], pred):
            conf[yt, yp] += 1
        correct += int((pred == y[te_idx]).sum())
        total += len(te_idx)
    return correct / max(total, 1), conf


def bins_of(tr: Trace, bins: int = 48) -> Dict[str, List[int]]:
    t, d = tr
    span = max(float(t[-1] - t[0]), 1e-3)
    up = np.histogram(t[d == 1] - t[0], bins=bins, range=(0, span))[0]
    dn = np.histogram(t[d == -1] - t[0], bins=bins, range=(0, span))[0]
    return {"up": up.tolist(), "down": dn.tolist(), "span": round(span, 3)}


# ------------------------------------------------------------------ evaluation
def evaluate(base: Dict[str, List[Trace]], name: str, rng: np.random.Generator, repeats: int = 6) -> Dict[str, Any]:
    fn, params, label = DEFENCES[name]
    classes = list(base)
    xs, ys = [], []
    n0 = n1 = 0
    dur0 = dur1 = 0.0
    sample: Dict[str, Any] = {}
    for ci, cls in enumerate(classes):
        for j, tr in enumerate(base[cls]):
            out = fn(tr, rng, **params)
            n0 += len(tr[0])
            n1 += len(out[0])
            dur0 += float(tr[0][-1])
            dur1 += float(out[0][-1])
            xs.append(features(out))
            ys.append(ci)
            if j == 0:
                sample[cls] = bins_of(out)
    seed = int(rng.integers(1 << 31))
    acc, conf = cross_eval(np.asarray(xs), np.asarray(ys), len(classes), np.random.default_rng(seed), repeats)
    acc_mlp, _ = cross_eval(np.asarray(xs), np.asarray(ys), len(classes), np.random.default_rng(seed), max(2, repeats // 2), "mlp")
    return {"defence": name, "label": label, "accuracy": round(acc, 4), "accuracy_mlp": round(acc_mlp, 4), "baseline": round(1 / len(classes), 4),
            "bandwidth_overhead": round(n1 / n0 - 1, 4), "latency_overhead": round(dur1 / dur0 - 1, 4),
            "classes": classes, "confusion": conf.tolist(), "sample": sample}


def make_base(per_class: int, rng: np.random.Generator, pages: Optional[Sequence[str]] = None) -> Dict[str, List[Trace]]:
    return {p: [gen_trace(p, rng) for _ in range(per_class)] for p in (pages or PAGES)}


def sweep(per_class: int = 30, seed: int = 1, names: Optional[Sequence[str]] = None, repeats: int = 5) -> Dict[str, Any]:
    if not 8 <= per_class <= 200:
        raise ValueError("per_class must be 8..200")
    rng = np.random.default_rng(seed)
    base = make_base(per_class, rng)
    rows = [evaluate(base, n, np.random.default_rng(seed + i + 1), repeats) for i, n in enumerate(names or DEFENCES)]
    return {"source": "model", "per_class": per_class, "classes": list(base), "results": rows}


# ------------------------------------------------------------------ live traces (real OnionSim cells)
# ------------------------------------------------------------------ live (measured) website fingerprinting
# Sites are real multi-resource pages served by the lab web server (onionsim/webserver.py SITE_NAMES):
# an HTML page plus 3-14 sub-resources, loaded like a browser (HTML first, then up to 6 resources in parallel).
MONITORED_SITES = ["news", "mail", "bank", "shop", "video", "forum", "wiki", "maps"]
UNMONITORED_SITES = ["jobs", "recipes", "games", "photos", "docs", "cloud", "radio", "school", "health", "gov", "dating", "crypto",
                     "blog", "comics", "cars", "pets", "garden", "movies", "books", "art", "science", "chat", "events", "tickets"]
LIVE_PAGES = {s: f"/site/{s}" for s in MONITORED_SITES}  # kept for the dashboard's class list


async def _load_site(oc: Any, base: str, name: str) -> None:
    import asyncio
    import re
    resp = await oc.fetch(f"{base}/site/{name}")
    refs = [r.decode() for r in re.findall(rb'src="(/site/[^"]+)"', resp.body)]
    for i in range(0, len(refs), 6):  # up to 6 parallel streams on the same circuit, like a browser's per-host pool
        await asyncio.gather(*[oc.fetch(base + r) for r in refs[i:i + 6]])


async def _collect_sites(run_dir: str, sites: Sequence[str], loads: int, shaping: str,
                         progress: Optional[Any] = None, scheme: str = "http") -> Dict[str, List[Trace]]:
    import os
    import time
    from pathlib import Path

    from onionsim import client as cl

    os.environ["ONIONSIM_SHAPING"] = shaping
    os.environ["ONIONSIM_FLUSH_TIMEOUT"] = "0.2"
    os.environ.pop("ONIONSIM_SHAPING_FILE", None)
    pub = cl.load_authority_pub(None, Path(run_dir) / "authority.key")
    oc = cl.OnionClient(f"{cl.CLIENT_PREFIX}39", pub, hops=3)
    await oc.bootstrap()
    port = cl.HTTPS_PORT if scheme == "https" else cl.HTTP_PORT
    base = f"{scheme}://{cl.WEB_HOST}:{port}"
    out: Dict[str, List[Trace]] = {p: [] for p in sites}
    done, total = 0, loads * len(sites)
    for _ in range(loads):
        for site in sites:
            if done % 10 == 0:
                await oc.bootstrap()   # fresh consensus now and then: churned relays come and go
            for attempt in range(4):   # like Tor: a failed circuit build (relay down) is retried on a new path
                await oc.reset()       # new circuit per visit, as a fresh browser session would get
                try:
                    await oc.ordinary_circuit()
                    break
                except cl.ClientError:
                    if attempt == 3:
                        raise
            rec: List[Tuple[float, int]] = []
            cl.TRACE_HOOK = lambda direction, rec=rec: rec.append((time.monotonic(), direction))
            try:
                await _load_site(oc, base, site)
            except Exception:  # noqa: BLE001 - a failed visit (churn, timeout) is dropped, as a crawler would
                rec.clear()
            finally:
                cl.TRACE_HOOK = None
            if len(rec) >= 8:
                t0 = rec[0][0]
                out[site].append((np.array([r[0] - t0 for r in rec]), np.array([r[1] for r in rec])))
            done += 1
            if progress:
                progress(done / total, f"{site} ({done}/{total})")
    await oc.shutdown()
    return out


def collect_live(run_dir: str, per_class: int = 20, shaping: str = "off", sites: Optional[Sequence[str]] = None,
                 progress: Optional[Any] = None) -> Dict[str, List[Trace]]:
    import asyncio
    return asyncio.run(_collect_sites(run_dir, list(sites or MONITORED_SITES), per_class, shaping, progress))


def open_world_eval(mon: Dict[str, List[Trace]], unmon: List[Trace], rng: np.random.Generator, repeats: int = 8, k: int = 3) -> Dict[str, float]:
    """Monitored sites + background of unseen sites.  kNN with an extra 'unmonitored' class (Wang et al. style).

    TPR: monitored visits labelled with the right site.  FPR: unmonitored visits labelled as some monitored site."""
    classes = [c for c in mon if len(mon[c]) >= 3]
    if not classes or len(unmon) < 4:
        return {"tpr": 0.0, "fpr": 0.0, "precision": 0.0}
    UN = len(classes)
    tp = fn = fp = tn = wrong = 0
    for _ in range(repeats):
        xtr, ytr, xte, yte = [], [], [], []
        for ci, c in enumerate(classes):
            idx = rng.permutation(len(mon[c]))
            cut = max(1, int(len(idx) * 0.75))
            xtr += [features(mon[c][i]) for i in idx[:cut]]
            ytr += [ci] * cut
            xte += [features(mon[c][i]) for i in idx[cut:]]
            yte += [ci] * (len(idx) - cut)
        ui = rng.permutation(len(unmon))
        half = len(ui) // 2
        xtr += [features(unmon[i]) for i in ui[:half]]
        ytr += [UN] * half
        xte += [features(unmon[i]) for i in ui[half:]]
        yte += [UN] * (len(ui) - half)
        pred = knn_predict(np.asarray(xtr), np.asarray(ytr), np.asarray(xte), k)
        for p_, y in zip(pred, yte):
            if y == UN:
                fp += p_ != UN
                tn += p_ == UN
            elif p_ == y:
                tp += 1
            elif p_ == UN:
                fn += 1
            else:
                wrong += 1
    pos = tp + fn + wrong
    return {"tpr": round(float(tp) / max(pos, 1), 4), "fpr": round(float(fp) / max(fp + tn, 1), 4),
            "precision": round(float(tp) / max(tp + fp + wrong, 1), 4)}


LIVE_CONFIGS = (("no defence", "off"), ("pad 100% + cover + delay 80 ms", "pad=1,cover=60,delay=80"),
                ("pad 100% + cover 150/s + delay 300 ms", "pad=1,cover=150,delay=300"))


def live_report(run_dir: str, per_class: int = 8, progress: Optional[Any] = None, unmonitored: int = 24,
                configs: Sequence[Tuple[str, str]] = LIVE_CONFIGS) -> Dict[str, Any]:
    """REAL cell traces of real multi-resource page loads through OnionSim, closed world + open world, per defence."""
    rows = []
    cells0 = dur0 = 0.0
    for ci, (label, shaping) in enumerate(configs):
        step = lambda f, m, ci=ci: progress((ci + f) / len(configs), f"{label}: {m}") if progress else None  # noqa: E731
        mon = collect_live(run_dir, per_class, shaping, MONITORED_SITES, lambda f, m: step(f * .7, m))
        un = collect_live(run_dir, 1, shaping, UNMONITORED_SITES[:unmonitored], lambda f, m: step(.7 + f * .3, "open world " + m))
        unl = [t for v in un.values() for t in v]
        ev = evaluate(mon, "none", np.random.default_rng(7), repeats=6)
        ow = open_world_eval(mon, unl, np.random.default_rng(11))
        cells = float(np.mean([len(t[0]) for v in mon.values() for t in v]))
        dur = float(np.mean([t[0][-1] for v in mon.values() for t in v]))
        if not rows:
            cells0, dur0 = cells, dur
        ev.update(defence=label, label=f"measured OnionSim cells, shaping={shaping}", shaping=shaping, open_world=ow,
                  traces=sum(len(v) for v in mon.values()), unmonitored_traces=len(unl),
                  bandwidth_overhead=round(cells / cells0 - 1, 4), latency_overhead=round(dur / dur0 - 1, 4),
                  mean_load_s=round(dur, 3))
        rows.append(ev)
    import os
    return {"source": "measured", "per_class": per_class, "classes": MONITORED_SITES, "unmonitored": UNMONITORED_SITES[:unmonitored],
            "geo": os.environ.get("ONIONSIM_GEO", "off"), "results": rows}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Website-fingerprinting lab")
    ap.add_argument("--per-class", type=int, default=30)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--live", action="store_true", help="record real cells from a running network")
    ap.add_argument("--run-dir", default="run")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = live_report(a.run_dir, a.per_class) if a.live else sweep(a.per_class, a.seed)
    if a.json:
        print(json.dumps(res))
        return 0
    print(f"source={res['source']}  classes={res['classes']}  random guess={1 / len(res['classes']):.0%}")
    print(f"{'defence':16s} {'accuracy':>9s} {'bandwidth':>10s} {'latency':>9s}")
    for r in res["results"]:
        print(f"{r['defence'][:16]:16s} {r['accuracy']:9.1%} {r['bandwidth_overhead']:+10.0%} {r['latency_overhead']:+9.0%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
