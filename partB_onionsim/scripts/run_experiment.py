#!/usr/bin/env python3
"""Automate OnionSim Experiments 1-5 (+ 3-hop vs 6-hop latency) and save plots to analysis/.

  1 visibility    what each link (client-guard, relay-relay, exit-server) reveals
  2 correlation   attacker Top-1 accuracy vs 5/10/20/40 clients, 10 runs each
  3 defence       accuracy vs padding bandwidth overhead / added latency (shaping on)
  4 transport     plain Tor vs obfs4 pcaps: handshake bytes, packet sizes, entropy, TLS
  5 http_https    plaintext visibility on the exit->server link, HTTP vs HTTPS
  latency         3-hop vs 6-hop circuit-setup + transfer latency

    sudo python scripts/run_experiment.py --exp all --resume
    sudo python scripts/run_experiment.py --exp 2 3 --quick           # smoke run

Live capture needs CAP_NET_RAW (root). Outputs: analysis/*.json, analysis/*.png.
"""
from __future__ import annotations

import argparse
import json
import math
import shutil
import statistics
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import matplotlib
import matplotlib.ticker

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
from attacker.capture import LiveCapture, iter_pcap  # noqa: E402
from attacker.score import build_truth, load_jsonl, score_capture, write_json  # noqa: E402
from benchmark import measure  # noqa: E402
from run_all import ROOT, WEB, Network, run_client_once  # noqa: E402

CLIENT_GRACE_S = 60.0
NEEDLE = b"onionsim-client"  # User-Agent of the OnionSim client: plaintext only where HTTP is readable
HANDSHAKE_PACKETS = 6
BLUE, ORANGE, INK, MUTED = "#257de0", "#f47230", "#191919", "#666666"


# ------------------------------------------------------------------ helpers
def mean_std(values: Sequence[float]) -> Tuple[float, float]:
    vals = [v for v in values if v is not None and not math.isnan(v)]
    if not vals:
        return 0.0, 0.0
    return statistics.fmean(vals), (statistics.stdev(vals) if len(vals) > 1 else 0.0)


def style_axes(ax: plt.Axes, xlabel: str, ylabel: str, title: str) -> None:
    ax.set_xlabel(xlabel, color=MUTED)
    ax.set_ylabel(ylabel, color=MUTED)
    ax.set_title(title, color=INK, loc="left", fontsize=11, fontweight="bold")
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#cfcfcf")
    ax.tick_params(colors=MUTED, labelsize=9)
    ax.grid(axis="y", color="#ececec", linewidth=0.8)
    ax.set_axisbelow(True)


def save_fig(fig: plt.Figure, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(path, dpi=160, facecolor="white")
    plt.close(fig)
    print(f"  plot -> {path}")


def client_latency_ms(truth_path: Path) -> float:
    """Mean per-download wall time (ms) from the clients' own truth log."""
    vals = [(r["t_end"] - r["t_start"]) * 1000 for r in (load_jsonl(truth_path) if truth_path.exists() else [])
            if r.get("event") == "transfer" and r.get("ok")]
    return statistics.fmean(vals) if vals else float("nan")


# -------------------------------------------------------------------- trial
def run_trial(tag: str, args: argparse.Namespace, *, n: int, shaping: str = "off", seed: int = 1) -> dict:
    """One attack run: start network, capture A+B, run N clients, score the attacker."""
    cache = args.out_dir / "runs" / f"{tag}.json"
    if args.resume and cache.exists():
        return json.loads(cache.read_text())
    run_dir = args.out_dir / "runs" / tag
    shutil.rmtree(run_dir, ignore_errors=True)
    try:
        with Network(run_dir, clients=n, shaping=shaping, dashboard=False, duration=args.duration, seed=seed) as net:
            net.start_infra()
            cap = LiveCapture().start()
            try:
                net.start_clients()
                finished = net.wait_clients(args.duration + CLIENT_GRACE_S)
                time.sleep(0.5)
            finally:
                cap.stop()
            dead = net.dead()
            if dead:
                raise RuntimeError(f"role(s) died: {dead}: {net._tail(dead[0], 8)}")
            truth = build_truth(cap.events, [net.truth_path])
            doc = score_capture(cap, truth, n_clients=n, lag_tolerance_s=args.lag_tolerance)
            latency = client_latency_ms(net.truth_path)
    except PermissionError:
        raise
    except (RuntimeError, TimeoutError, OSError) as exc:
        return {"tag": tag, "n": n, "shaping": shaping, "error": str(exc)}
    s = doc["summary"]
    if s["n_flows"] == 0:
        return {"tag": tag, "n": n, "shaping": shaping,
                "error": "no flows matched ground truth (check capture privileges and the client truth log)"}
    result = {"tag": tag, "n": n, "shaping": shaping, "seed": seed, "finished": finished,
              "accuracy": s["top1_accuracy"], "baseline": s["random_baseline"], "fpr": s["false_positive_rate"],
              "tpr": s["true_positive_rate"], "n_flows": s["n_flows"], "amplification": doc["bandwidth"]["amplification"],
              "latency_ms": latency}
    write_json(doc, run_dir / "attacker_results.json")
    write_json(doc, args.out_dir / "attacker_results.json")  # latest run, for the dashboard
    if not args.keep_logs:
        shutil.rmtree(run_dir, ignore_errors=True)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(result, indent=2))
    return result


def sweep(tag_prefix: str, args: argparse.Namespace, n: int, shaping: str) -> List[dict]:
    good = []
    for r in range(args.runs):
        res = run_trial(f"{tag_prefix}_r{r}", args, n=n, shaping=shaping, seed=100 + r)
        if "error" in res:
            print(f"    run {r}: FAILED {res['error'][:160]}")
        else:
            print(f"    run {r}: top1={res['accuracy']:.0%} fpr={res['fpr']:.1%} flows={res['n_flows']}")
            good.append(res)
    return good


def run_onion_once(net: Network) -> dict:
    """One request to the onion service (6 relays, no exit) via `client --once --mode onion`."""
    import subprocess
    from run_all import PY
    argv = [PY, "-m", "onionsim.client", "--once", "--mode", "onion", "--onion", net.onion_address(), "--path", "/",
            "--preview", "0", *net.client_argv_base()]
    out = subprocess.run(argv, cwd=ROOT, env=net.child_env({"ONIONSIM_SHAPING": "off"}), capture_output=True,
                         text=True, timeout=90)
    return {"stdout": out.stdout.strip()[-200:]} if out.returncode == 0 else {"error": (out.stderr or out.stdout)[-200:]}


# ------------------------------------------------------------- experiments
def exp1_visibility(args: argparse.Namespace) -> dict:
    print("[exp1] visibility per observation point")
    out: Dict[str, dict] = {}
    for name in ("ordinary", "onion"):
        with Network(args.out_dir / "runs" / f"exp1_{name}", clients=0, dashboard=False, mode=name) as net:
            net.start_infra()
            cap = LiveCapture(needles=[NEEDLE]).start()
            try:
                url = f"http://{WEB[0]}:{WEB[1]}/blob/50"
                res = run_client_once(net, url) if name == "ordinary" else run_onion_once(net)
                time.sleep(0.5)
            finally:
                cap.stop()
        out[name] = {"client_result": res, "needle": NEEDLE.decode(), "links": cap.to_dict()["links"]}
        print(f"  {name}: {'client error: ' + res['error'] if 'error' in res else 'ok'}")
        print(f"    {'link':<14}{'endpoints':>10}{'plain HTTP':>12}{'TLS recs':>10}{'cell-framed':>13}{'needle hits':>13}")
        for link, d in out[name]["links"].items():
            print(f"    {link:<14}{len(d['endpoints']):>10}{d['plain_http_packets']:>12}{d['tls_record_packets']:>10}"
                  f"{d['cell_framed_ratio']:>13.0%}{sum(d['needle_hits'].values()):>13}")
    (args.out_dir / "exp1_visibility.json").write_text(json.dumps(out, indent=2))
    return out


def exp2_correlation(args: argparse.Namespace) -> dict:
    print(f"[exp2] timing correlation, clients={args.clients}, runs={args.runs}")
    table: Dict[str, dict] = {}
    for n in args.clients:
        print(f"  N={n}")
        runs = sweep(f"exp2_n{n}", args, n, "off")
        acc, fpr = [r["accuracy"] for r in runs], [r["fpr"] for r in runs]
        table[str(n)] = {"n": n, "runs": runs, "accuracy_mean": mean_std(acc)[0], "accuracy_std": mean_std(acc)[1],
                         "fpr_mean": mean_std(fpr)[0], "baseline": 1.0 / n, "ok_runs": len(runs)}
        print(f"    => top1 {table[str(n)]['accuracy_mean']:.1%} +- {table[str(n)]['accuracy_std']:.1%}"
              f" vs random {1 / n:.1%}, FPR {table[str(n)]['fpr_mean']:.1%}")
    (args.out_dir / "exp2_correlation.json").write_text(json.dumps(table, indent=2))
    rows = [v for v in table.values() if v["ok_runs"]]
    if rows:
        fig, ax = plt.subplots(figsize=(6.4, 4.0))
        xs = [r["n"] for r in rows]
        ax.errorbar(xs, [r["accuracy_mean"] for r in rows], yerr=[r["accuracy_std"] for r in rows], color=BLUE,
                    marker="o", markersize=7, linewidth=2, capsize=3, label="Timing-correlation attack (Top-1)")
        ax.plot(xs, [r["baseline"] for r in rows], color=ORANGE, marker="s", markersize=6, linewidth=2,
                linestyle="--", label="Random guess (1/N)")
        ax.set_xticks(xs)
        ax.set_ylim(0, 1.05)
        ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0))
        style_axes(ax, "Concurrent clients (N)", "Top-1 accuracy", f"Accuracy vs clients ({args.runs} runs each, mean ± SD)")
        ax.legend(frameon=False, fontsize=9, labelcolor=INK)
        save_fig(fig, args.out_dir / "accuracy_vs_clients.png")
    return table


def pad_cfg(p: float) -> str:
    return "off" if p == 0 else f"pad={p:g},cover={p * 100:g}"


def delay_cfg(d: float) -> str:
    return "off" if d == 0 else f"delay={d:g}"


def exp3_defence(args: argparse.Namespace) -> dict:
    n = args.defence_n
    print(f"[exp3] defence at N={n}: padding levels {args.pad_levels}, delay levels {args.delay_levels} ms")
    settings = [("pad", p, pad_cfg(p)) for p in args.pad_levels] + \
               [("delay", d, delay_cfg(d)) for d in args.delay_levels if d > 0]
    results: List[dict] = []
    for kind, level, cfg in settings:
        print(f"  {kind}={level:g} ({cfg})")
        runs = sweep(f"exp3_{kind}{level:g}", args, n, cfg)
        acc = [r["accuracy"] for r in runs]
        results.append({"kind": kind, "level": level, "shaping": cfg, "ok_runs": len(runs),
                        "accuracy_mean": mean_std(acc)[0], "accuracy_std": mean_std(acc)[1],
                        "amplification": mean_std([r["amplification"] for r in runs])[0],
                        "latency_ms": mean_std([r["latency_ms"] for r in runs])[0], "runs": runs})
    base = next((r for r in results if r["shaping"] == "off" and r["ok_runs"]), None)
    for r in results:
        r["bandwidth_overhead_pct"] = (r["amplification"] / base["amplification"] - 1) * 100 if base and base["amplification"] else 0.0
        r["added_latency_ms"] = r["latency_ms"] - base["latency_ms"] if base else 0.0
    doc = {"n_clients": n, "baseline_accuracy_random": 1.0 / n, "settings": results}
    (args.out_dir / "exp3_defence.json").write_text(json.dumps(doc, indent=2))
    good = [r for r in results if r["ok_runs"]]
    if good:
        fig, axes = plt.subplots(1, 2, figsize=(10.4, 4.0), sharey=True)
        for ax, field, xlabel, title in ((axes[0], "bandwidth_overhead_pct", "Bandwidth overhead (%)", "Accuracy vs padding cost"),
                                         (axes[1], "added_latency_ms", "Added latency per download (ms)", "Accuracy vs latency cost")):
            for kind, color, marker, label in (("pad", BLUE, "o", "Padding sweep (dummy DROP cells)"),
                                               ("delay", ORANGE, "s", "Delay sweep (random chunk delay)")):
                pts = sorted([r for r in good if r["kind"] == kind or r["shaping"] == "off"], key=lambda r: r[field])
                ax.errorbar([r[field] for r in pts], [r["accuracy_mean"] for r in pts], yerr=[r["accuracy_std"] for r in pts],
                            color=color, marker=marker, markersize=7, linewidth=2, capsize=3, label=label)
            ax.axhline(1.0 / n, color=MUTED, linestyle=":", linewidth=1.5, label=f"Random guess (1/{n})")
            ax.set_ylim(0, 1.05)
            ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0))
            style_axes(ax, xlabel, "Top-1 accuracy", title)
        axes[0].legend(frameon=False, fontsize=8, labelcolor=INK)
        save_fig(fig, args.out_dir / "accuracy_vs_cost.png")
    return doc


def pcap_profile(path: Path) -> dict:
    sizes: List[int] = []
    buf = bytearray()
    first_flow: Optional[frozenset] = None
    handshake = flow_pkts = 0
    hello = False
    for pkt in iter_pcap(path):
        n = len(pkt.payload)
        if not n:
            continue
        flow = frozenset(((pkt.src, pkt.sport), (pkt.dst, pkt.dport)))
        first_flow = first_flow or flow
        if flow == first_flow and flow_pkts < HANDSHAKE_PACKETS:
            handshake += n
            flow_pkts += 1
        sizes.append(n)
        if len(buf) < 8_000_000:
            buf.extend(pkt.payload)
        if n > 6 and pkt.payload[0] == 0x16 and pkt.payload[1] == 0x03 and pkt.payload[5] == 0x01:
            hello = True
    if not sizes:
        return {"error": "no TCP payload packets"}
    counts = np.bincount(np.frombuffer(bytes(buf), dtype=np.uint8), minlength=256).astype(float)
    prob = counts[counts > 0] / counts.sum()
    ordered = sorted(sizes)
    common = sorted(((s, sizes.count(s)) for s in set(sizes)), key=lambda kv: -kv[1])[:3]
    return {"packets": len(sizes), "bytes": sum(sizes), "handshake_bytes_first_6_pkts": handshake,
            "size_mean": statistics.fmean(sizes), "size_std": statistics.pstdev(sizes), "size_p50": ordered[len(ordered) // 2],
            "size_p90": ordered[int(0.9 * (len(ordered) - 1))], "size_max": ordered[-1],
            "top_sizes": [{"size": s, "count": c} for s, c in common],
            "entropy_bits_per_byte": float(-(prob * np.log2(prob)).sum()), "tls_client_hello_visible": hello}


def exp4_transport(args: argparse.Namespace) -> dict:
    print("[exp4] plain Tor vs obfs4")
    if not (args.plain_pcap and args.obfs4_pcap):
        msg = "skipped: pass --plain-pcap and --obfs4-pcap (classic pcap of client->guard and client->obfs4 bridge)"
        print(f"  {msg}")
        return {"skipped": msg}
    doc = {"plain_tor": pcap_profile(args.plain_pcap), "obfs4": pcap_profile(args.obfs4_pcap)}
    for name, d in doc.items():
        print(f"  {name}: " + (d.get("error") or f"handshake={d['handshake_bytes_first_6_pkts']}B  entropy={d['entropy_bits_per_byte']:.3f} b/B  "
                               f"size p50/p90={d['size_p50']}/{d['size_p90']}  TLS ClientHello visible={d['tls_client_hello_visible']}"))
    (args.out_dir / "exp4_transport.json").write_text(json.dumps(doc, indent=2))
    return doc


def exp5_http_https(args: argparse.Namespace) -> dict:
    print("[exp5] HTTP vs HTTPS at the exit->server link")
    doc: Dict[str, dict] = {}
    with Network(args.out_dir / "runs" / "exp5", clients=0, dashboard=False) as net:
        net.start_infra()
        for scheme, port in (("http", WEB[1]), ("https", WEB[2])):
            cap = LiveCapture(needles=[NEEDLE]).start()
            try:
                res = run_client_once(net, f"{scheme}://{WEB[0]}:{port}/blob/50")
                time.sleep(0.5)
            finally:
                cap.stop()
            links = cap.to_dict()["links"]
            link, guard = links.get("exit-server", {}), links.get("client-guard", {})
            doc[scheme] = {"client_result": res, "needle": NEEDLE.decode(),
                           "exit_link_plain_http_packets": link.get("plain_http_packets", 0),
                           "exit_link_tls_record_packets": link.get("tls_record_packets", 0),
                           "request_readable_at_exit_link": sum(link.get("needle_hits", {}).values()) > 0,
                           "request_readable_at_guard_link": sum(guard.get("needle_hits", {}).values()) > 0}
            d = doc[scheme]
            print(f"  {scheme.upper():<6} exit link: plain-HTTP pkts={d['exit_link_plain_http_packets']} "
                  f"TLS pkts={d['exit_link_tls_record_packets']} request readable={d['request_readable_at_exit_link']} "
                  f"| guard link readable={d['request_readable_at_guard_link']}")
    (args.out_dir / "exp5_http_https.json").write_text(json.dumps(doc, indent=2))
    return doc


def exp_latency(args: argparse.Namespace) -> dict:
    print("[latency] 3-hop vs 6-hop")
    res = {m: measure(m, args.runs, args.latency_kb, run_dir=args.out_dir / "runs" / f"lat_{m}") for m in ("3hop", "6hop")}
    for m, r in res.items():
        print(f"  {r['label']}: setup {r['circuit_setup_ms']['mean']:.1f} ms, transfer {r['transfer_ms']['mean']:.1f} ms, failures {r['failures']}")
    (args.out_dir / "latency_3v6.json").write_text(json.dumps({m: {k: v for k, v in r.items() if k != "samples"} for m, r in res.items()}, indent=2))
    if all(r["circuit_setup_ms"]["n"] for r in res.values()):
        fig, ax = plt.subplots(figsize=(6.0, 4.0))
        x = np.arange(2)
        for off, key, color, label in ((-0.19, "circuit_setup_ms", BLUE, "Circuit setup"), (0.19, "transfer_ms", ORANGE, f"Transfer ({args.latency_kb} kB)")):
            means = [res[m][key]["mean"] for m in ("3hop", "6hop")]
            ax.bar(x + off, means, 0.36, yerr=[res[m][key]["std"] for m in ("3hop", "6hop")], color=color, capsize=3, label=label)
            for xi, v in zip(x + off, means):
                ax.text(xi, v, f"{v:.0f}", ha="center", va="bottom", fontsize=8, color=INK)
        ax.set_xticks(x, ["3-hop", "6-hop"])
        style_axes(ax, "Circuit length", "Latency (ms)", f"3-hop vs 6-hop latency ({args.runs} runs, mean ± SD)")
        ax.legend(frameon=False, fontsize=9, labelcolor=INK)
        save_fig(fig, args.out_dir / "latency_3hop_vs_6hop.png")
    return res


EXPERIMENTS = {"1": exp1_visibility, "2": exp2_correlation, "3": exp3_defence, "4": exp4_transport,
               "5": exp5_http_https, "latency": exp_latency}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Run OnionSim experiments 1-5 and plot results")
    ap.add_argument("--exp", nargs="+", choices=[*EXPERIMENTS, "all"], default=["all"])
    ap.add_argument("--clients", nargs="+", type=int, default=[5, 10, 20, 40])
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--duration", type=float, default=30.0, help="client workload seconds per run")
    ap.add_argument("--defence-n", type=int, default=20)
    ap.add_argument("--pad-levels", nargs="+", type=float, default=[0, 0.25, 0.5, 1.0, 2.0])
    ap.add_argument("--delay-levels", nargs="+", type=float, default=[0, 50, 100, 250, 500])
    ap.add_argument("--lag-tolerance", type=float, default=0.1, help="attacker: seconds around the global lag")
    ap.add_argument("--latency-kb", type=int, default=100, choices=(50, 100, 250, 500))
    ap.add_argument("--plain-pcap", type=Path)
    ap.add_argument("--obfs4-pcap", type=Path)
    ap.add_argument("--out-dir", type=Path, default=ROOT / "analysis")
    ap.add_argument("--resume", action="store_true", help="reuse finished runs in analysis/runs/")
    ap.add_argument("--keep-logs", action="store_true")
    ap.add_argument("--quick", action="store_true", help="smoke settings: N=5,10; 2 runs; 12 s; fewer levels")
    args = ap.parse_args(argv)
    if args.quick:
        args.clients, args.runs, args.duration, args.defence_n = [5, 10], 2, 12.0, 10
        args.pad_levels, args.delay_levels = [0, 1.0], [0, 100]
    if any(not 1 <= n <= 40 for n in args.clients) or not 1 <= args.defence_n <= 40:
        ap.error("client counts must be 1..40")
    args.out_dir = args.out_dir.resolve()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    selected = list(EXPERIMENTS) if "all" in args.exp else args.exp
    try:
        for key in selected:
            EXPERIMENTS[key](args)
    except PermissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\ninterrupted (rerun with --resume to continue)", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
