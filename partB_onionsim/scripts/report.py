#!/usr/bin/env python3
"""One-command research report: measured attacks vs models, guard Monte Carlo, Red-Team Arena.

    python3 scripts/report.py [--out analysis/OnionLab_Report.pdf]

Reads analysis/measured_*.json when present (run the War Room "measure" buttons first); every
figure is labelled MEASURED or MODEL.  Part A (real Tor via Chutney) is reported only if
analysis/partA.json exists; otherwise it is stated as not measured.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT)]

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from reportlab.lib import colors  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # noqa: E402
from reportlab.lib.units import cm  # noqa: E402
from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle  # noqa: E402

from attacker import arena, guardsim  # noqa: E402
from onionsim.netmodel import make_network  # noqa: E402

ANALYSIS = ROOT / "analysis"
PAL = {"red": "#d6336c", "blue": "#1c7ed6", "green": "#2f9e44", "amber": "#e67700", "grey": "#868e96"}


def load(name: str) -> Optional[Dict[str, Any]]:
    p = ANALYSIS / name
    return json.loads(p.read_text()) if p.is_file() else None


def wilson(p: float, n: int, z: float = 1.96) -> tuple[float, float]:
    if n <= 0:
        return 0.0, 0.0
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** .5) / d
    return max(0.0, c - h), min(1.0, c + h)


def fig_timing(t: Dict[str, Any], out: Path) -> None:
    rows = t["results"]
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    xs = range(len(rows))
    for off, key, col, lab in ((-.2, "top1", PAL["red"], "top-1"), (.2, "top3", PAL["blue"], "top-3")):
        vals = [r[key] for r in rows]
        err = [[v - wilson(v, r["n_flows"])[0] for v, r in zip(vals, rows)], [wilson(v, r["n_flows"])[1] - v for v, r in zip(vals, rows)]]
        ax.bar([x + off for x in xs], vals, .38, yerr=err, color=col, label=lab, capsize=3)
    ax.axhline(rows[0]["baseline"], color=PAL["grey"], ls="--", label="random guess")
    ax.set_xticks(list(xs))
    ax.set_xticklabels([f"{r['label']}\n+{r['bandwidth_overhead'] * 100:.0f}% bw" for r in rows], fontsize=7)
    ax.set_ylim(0, 1)
    ax.set_ylabel("attacker accuracy")
    ax.legend(fontsize=8)
    ax.set_title("MEASURED: end-to-end timing correlation on live OnionSim traffic (95% Wilson CI)", fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=170)
    plt.close(fig)


def fig_wf(w: Dict[str, Any], out: Path) -> None:
    rows = w["results"]
    n = w["per_class"] * len(w["classes"])
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    xs = range(len(rows))
    for off, key, col, lab in ((-.2, "accuracy", PAL["amber"], "kNN"), (.2, "accuracy_mlp", PAL["red"], "neural (MLP)")):
        vals = [r.get(key, 0) for r in rows]
        err = [[v - wilson(v, n)[0] for v in vals], [wilson(v, n)[1] - v for v in vals]]
        ax.bar([x + off for x in xs], vals, .38, yerr=err, color=col, label=lab, capsize=3)
    ax.axhline(rows[0]["baseline"], color=PAL["grey"], ls="--", label="random guess")
    ax.set_xticks(list(xs))
    ax.set_xticklabels([f"{r['defence']}\n+{r['latency_overhead'] * 100:.0f}% lat" for r in rows], fontsize=6.5)
    ax.set_ylim(0, 1)
    ax.legend(fontsize=8)
    ax.set_title("MEASURED: website fingerprinting on real cell directions", fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=170)
    plt.close(fig)


def fig_guard(out: Path) -> Dict[str, float]:
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    final: Dict[str, float] = {}
    r = guardsim.run(f_guard=0.05, f_exit=0.05, users=4000, seed=3)
    final: Dict[str, float] = {}
    for strat, col in zip(guardsim.STRATEGIES, (PAL["red"], PAL["amber"], PAL["green"])):
        c = r["curves"][strat]
        ax.plot(r["days"], c["deanonymised"], color=col, label=strat)
        final[strat] = c["deanonymised"][-1]
    ax.set_xlabel("days")
    ax.set_ylabel("users de-anonymised")
    ax.set_ylim(0, 1)
    ax.legend(fontsize=8)
    ax.set_title("MODEL: 5% guards + 5% exits controlled by the adversary", fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=170)
    plt.close(fig)
    return final


def fig_arena(out: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    fig, axs = plt.subplots(1, 2, figsize=(6.6, 3.0), sharey=True)
    for ax, (kind, budget) in zip(axs, (("lab", 200), ("large", 100))):
        net = make_network(kind)
        atk = arena.greedy(net, budget)
        vals, labs = [], []
        for mode in arena.GUARD_MODES:
            for hops in (3, 6):
                r = arena.play(net, atk, guard_mode=mode, hops=hops, users=2000, days=90, seed=2)
                vals.append(r["deanonymised"])
                labs.append(f"{mode}\n{hops}h")
                rows.append({"network": kind, "budget": budget, "guard_mode": mode, "hops": hops, "deanonymised": r["deanonymised"]})
        ax.bar(range(len(vals)), vals, color=[PAL["red"] if v > .5 else PAL["green"] for v in vals])
        ax.set_xticks(range(len(vals)))
        ax.set_xticklabels(labs, fontsize=6)
        ax.set_title(f"{kind} net, budget {budget}", fontsize=8)
        ax.set_ylim(0, 1)
    axs[0].set_ylabel("users de-anonymised")
    fig.suptitle("MODEL (real path selection, simulated users): greedy adversary vs defences", fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=170)
    plt.close(fig)
    return rows


def fig_wf_open(w: Dict[str, Any], out: Path) -> None:
    rows = [r for r in w["results"] if r.get("open_world")]
    fig, ax = plt.subplots(figsize=(6.4, 2.8))
    xs = range(len(rows))
    ax.bar([x - .2 for x in xs], [r["open_world"]["tpr"] for r in rows], .38, color=PAL["red"], label="TPR (monitored site recognised)")
    ax.bar([x + .2 for x in xs], [r["open_world"]["fpr"] for r in rows], .38, color=PAL["grey"], label="FPR (unseen site flagged)")
    ax.set_xticks(list(xs))
    ax.set_xticklabels([r["defence"] for r in rows], fontsize=7)
    ax.set_ylim(0, 1)
    ax.legend(fontsize=7)
    ax.set_title(f"MEASURED open world: {len(w['classes'])} monitored sites vs {len(w.get('unmonitored', []))} unseen sites", fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=170)
    plt.close(fig)


def fig_arena_live(a: Dict[str, Any], out: Path) -> None:
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    for mode, col in (("random", PAL["red"]), ("sticky", PAL["green"])):
        if mode in a:
            c = a[mode]["curve"]
            ax.plot(c["x"], c["deanonymised"], color=col, lw=2, label=f"{mode} guard: de-anonymised")
            ax.plot(c["x"], c["guard_exposed"], color=col, ls="--", lw=1, label=f"{mode} guard: guard compromised")
    ax.set_ylim(0, 1)
    ax.set_xlabel("simulated day (one round of real circuits)")
    ax.legend(fontsize=7)
    ax.set_title("MEASURED: real circuits on the running network, attacker view from relay logs", fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=170)
    plt.close(fig)


def fig_ab(pa: Dict[str, Any], out: Path) -> None:
    fig, axs = plt.subplots(1, 2, figsize=(6.8, 2.9))
    ks = ["50", "100", "250", "500"]
    for off, sysname, col in ((-.2, "tor", PAL["amber"]), (.2, "onionsim", PAL["blue"])):
        axs[0].bar([i + off for i in range(4)], [pa["latency"][sysname][k]["total_ms_median"] or 0 for k in ks], .38, color=col,
                   label="real Tor (Part A)" if sysname == "tor" else "OnionSim (Part B)")
    axs[0].set_xticks(range(4))
    axs[0].set_xticklabels([k + " KB" for k in ks], fontsize=7)
    axs[0].set_ylabel("median download ms", fontsize=7)
    axs[0].legend(fontsize=6)
    labels = ["kNN", "neural", "random"]
    for off, sysname, col in ((-.2, "tor", PAL["amber"]), (.2, "onionsim", PAL["blue"])):
        w = pa["wf"][sysname]
        axs[1].bar([i + off for i in range(3)], [w.get("accuracy", 0), w.get("accuracy_mlp", 0), w.get("baseline", 0)], .38, color=col)
    axs[1].set_xticks(range(3))
    axs[1].set_xticklabels(labels, fontsize=7)
    axs[1].set_ylim(0, 1)
    axs[1].set_title("WF accuracy", fontsize=8)
    fig.suptitle("MEASURED: Part A (real Tor, Chutney) vs Part B (OnionSim), same client and sites", fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=170)
    plt.close(fig)


def fig_pow(d: Dict[str, Any], out: Path) -> None:
    R = d["results"]
    fig, axs = plt.subplots(1, 2, figsize=(6.8, 2.9))
    vals = [r["legit"]["success_rate"] for r in R]
    errs = [[v - wilson(v, r["legit"]["attempts"])[0] for v, r in zip(vals, R)], [wilson(v, r["legit"]["attempts"])[1] - v for v, r in zip(vals, R)]]
    axs[0].bar(range(len(R)), vals, yerr=errs, capsize=3, color=[PAL["green"] if v > .8 else PAL["amber"] if v > .5 else PAL["red"] for v in vals])
    axs[0].set_xticks(range(len(R)))
    axs[0].set_xticklabels(["no attack", "flood\nPoW off", "flood\nPoW on", "flood, PoW on\nbots solve"], fontsize=6.5)
    axs[0].set_ylim(0, 1.05)
    axs[0].set_ylabel("honest users connected", fontsize=7)
    for i, r in enumerate(R):
        if r.get("timeline") and r["flood"]:
            axs[1].plot([x["t"] for x in r["timeline"]], [x["effort"] for x in r["timeline"]], label=r["label"].replace("flood, ", ""))
    axs[1].set_xlabel("seconds", fontsize=7)
    axs[1].set_ylabel("suggested PoW effort (bits)", fontsize=7)
    axs[1].legend(fontsize=5.5)
    fig.suptitle("MEASURED: real INTRODUCE1 flood against the live onion service", fontsize=8)
    fig.tight_layout()
    fig.savefig(out, dpi=170)
    plt.close(fig)


def _table(rows: List[List[Any]]) -> Table:
    tb = Table(rows, repeatRows=1)
    tb.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 7.5), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe4ff")),
                            ("GRID", (0, 0), (-1, -1), .3, colors.grey)]))
    return tb


def build(out_pdf: Path) -> Path:
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("s", parent=body, fontSize=8, textColor=colors.HexColor("#555555"))
    h1, h2 = ss["Title"], ss["Heading2"]
    tmp = Path(tempfile.mkdtemp(prefix="olrep_"))
    t, w, al, pa = load("measured_timing.json"), load("measured_wf.json"), load("arena_live.json"), load("partA.json")
    story: List[Any] = [Paragraph("OnionLab: Where Tor Holds and Where It Does Not", h1),
                        Paragraph("Loopback-only private Tor lab. MEASURED figures come from real processes and packets captured on lo; "
                                  "MODEL figures come from simulation and are labelled as such. Nothing here touches the public Tor network.", body),
                        Spacer(1, 6), Paragraph("0. Test bed", h2)]
    geo = (w or t or {}).get("geo", "off")
    story += [Paragraph("OnionSim (Part B) runs every relay as its own process with its own keys. With realism on (run_all --realistic): "
                        "30 relays + 6 exits, Tor-like bandwidth-weighted path selection with lognormal relay bandwidths, per-country "
                        "propagation delay and jitter applied to every socket write (client in PK, relays mostly in DE/US/NL/FR...), relay "
                        f"churn (a relay fails and returns every minute, keeping its identity), and a lab key log for decryption. Measurements below ran with geo={geo}.", body)]
    story += [Paragraph("1. Timing correlation (measured)", h2)]
    if t:
        fig_timing(t, tmp / "t.png")
        story += [Image(str(tmp / "t.png"), 15 * cm, 7.5 * cm)]
        rows = [["defence", "flows", "top-1", "95% CI", "top-3", "random", "bandwidth"]]
        for r in t["results"]:
            ci = r.get("top1_ci95") or wilson(r["top1"], r["n_flows"])
            rows.append([r["label"], r["n_flows"], f"{r['top1'] * 100:.0f}%", f"{ci[0] * 100:.0f}-{ci[1] * 100:.0f}%", f"{r['top3'] * 100:.0f}%",
                         f"{r['baseline'] * 100:.0f}%", f"+{r['bandwidth_overhead'] * 100:.0f}%"])
        story += [_table(rows), Paragraph(f"{t.get('repeats', 1)} interleaved round(s) per configuration. Flows from one client are not independent, "
                                          "so the intervals are optimistic.", small)]
    else:
        story += [Paragraph("Not measured yet (War Room: Re-measure).", body)]
    story += [Paragraph("2. Website fingerprinting on real page loads (measured)", h2)]
    if w:
        fig_wf(w, tmp / "w.png")
        story += [Image(str(tmp / "w.png"), 15 * cm, 7.5 * cm)]
        if any(r.get("open_world") for r in w["results"]):
            fig_wf_open(w, tmp / "wo.png")
            story += [Image(str(tmp / "wo.png"), 15 * cm, 6.5 * cm)]
        story += [Paragraph(f"Sites are multi-resource pages (HTML plus 3-14 sub-resources) loaded like a browser, a new circuit per visit; "
                            f"{w['per_class']} visits per monitored site. Cell directions are recorded at the client, i.e. what an observer of the "
                            "client-guard link sees. Padding and delay raise cost far more than they lower accuracy.", body)]
    else:
        story += [Paragraph("Not measured yet.", body)]
    story += [PageBreak(), Paragraph("3. Guards and the red-team arena", h2)]
    if al:
        fig_arena_live(al, tmp / "al.png")
        story += [Image(str(tmp / "al.png"), 15 * cm, 7 * cm)]
        rows = [["guard policy", "users", "real circuits", "guard+exit both bad", "guards / user", "de-anonymised", "correlation success"]]
        for mode in ("random", "sticky"):
            if mode in al:
                r = al[mode]
                rows.append([mode, r["params"]["users"], f"{r['circuits_ok']}/{r['circuits']}", r["both_ends_bad"], r["distinct_guards_per_user"],
                             f"{r['deanonymised'] * 100:.0f}%", f"{r['params']['p_corr'] * 100:.0f}% ({r['params']['p_corr_source']})"])
        story += [_table(rows), Paragraph("Each simulated user is a real OnionSim client; compromise is read from the compromised relays' own records. "
                                          "Days are compressed rounds, so guard rotation never triggers.", small)]
    else:
        story += [Paragraph("Live arena not run yet (War Room card 12, network 'LIVE').", body)]
    try:
        fin = fig_guard(tmp / "g.png")
        story += [Paragraph("Model for comparison (one year, 5% guards + 5% exits malicious): " + ", ".join(f"{k} {v * 100:.0f}%" for k, v in fin.items()) + ".", body),
                  Image(str(tmp / "g.png"), 13 * cm, 6.5 * cm)]
    except Exception as exc:  # noqa: BLE001 - the report must still build
        story += [Paragraph(f"Guard model unavailable: {exc}", small)]
    rows_m = fig_arena(tmp / "a.png")
    story += [Image(str(tmp / "a.png"), 15 * cm, 6.8 * cm),
              Paragraph("MODEL arena (greedy budgeted adversary): " + "; ".join(f"{r['network']} {r['guard_mode']} {r['hops']}h {r['deanonymised'] * 100:.0f}%" for r in rows_m) +
                        ". More hops do not help against a guard+exit adversary; guard policy does.", small)]
    pw = load("measured_pow.json")
    story += [PageBreak(), Paragraph("4. Onion-service flood vs proof-of-work (measured)", h2)]
    if pw:
        fig_pow(pw, tmp / "pw.png")
        story += [Image(str(tmp / "pw.png"), 16 * cm, 6.8 * cm)]
        rows = [["scenario", "users ok", "median connect", "bot INTRODUCE1/s", "service served", "shed", "effort"]]
        for r in pw["results"]:
            lg, sv = r["legit"], r["service"]
            rows.append([r["label"], f"{lg['success']}/{lg['attempts']}", f"{lg['latency_ms_median'] / 1000:.1f} s" if lg["latency_ms_median"] else "-",
                         r["bots"]["intro_rate"], sv["served"], sv["dropped"] + sv["expired"],
                         f"{r['pow_effort']}->{r.get('effort_peak', r['pow_effort'])}" if r["pow_effort"] else "off"])
        story += [_table(rows), Paragraph(
            f"Bots send valid, sealed INTRODUCE1 cells over real introduction circuits; each forces the service to build a 4-hop rendezvous "
            f"circuit. The service runs {pw['service_workers']} rendezvous workers and a {pw['service_queue']}-entry queue ordered by verified "
            f"effort; under pressure from requests that paid the current price it raises the suggested effort one bit every 3 s and "
            f"republishes its descriptor. Solving bots get one core each ({pw['hashrate_per_core'] / 1e6:.2f} M SHA-256/s here) and follow "
            f"the descriptor. {pw['seconds_per_scenario']:.0f} s per scenario, 3 honest users.", body)]
    else:
        story += [Paragraph("Not measured yet (War Room card 4: Flood the live onion service).", body)]
    story += [PageBreak(), Paragraph("5. Part A (real Tor) vs Part B (OnionSim)", h2)]
    if pa:
        fig_ab(pa, tmp / "ab.png")
        story += [Image(str(tmp / "ab.png"), 16 * cm, 6.8 * cm)]
        rows = [["size", "Tor ttfb", "Tor total", "OnionSim ttfb", "OnionSim total"]]
        for k in ("50", "100", "250", "500"):
            a_, b_ = pa["latency"]["tor"][k], pa["latency"]["onionsim"][k]
            rows.append([k + " KB", a_["ttfb_ms_median"], a_["total_ms_median"], b_["ttfb_ms_median"], b_["total_ms_median"]])
        story += [_table(rows), Paragraph(f"{pa['tor_version']}. WF: Tor kNN {pa['wf']['tor'].get('accuracy', 0) * 100:.0f}% / neural {pa['wf']['tor'].get('accuracy_mlp', 0) * 100:.0f}% "
                                          f"vs OnionSim kNN {pa['wf']['onionsim'].get('accuracy', 0) * 100:.0f}% / neural {pa['wf']['onionsim'].get('accuracy_mlp', 0) * 100:.0f}%. "
                                          + pa.get("notes", ""), body)]
    else:
        story += [Paragraph("Not measured yet: run partA_chutney/scripts/run_compare.sh.", body)]
    story += [Paragraph("6. Packet Walk", h2),
              Paragraph("The War Room builds a real circuit over a user-chosen path, captures every frame on lo and decrypts each cell with "
                        "the keys the relays wrote to the lab key log, exactly as the receiving relay did. The capture can be exported as a "
                        "pcap and opened in Wireshark with wireshark/onionsim.lua.", body),
              Paragraph("7. Limitations", h2),
              Paragraph("One machine; WAN delay is emulated in the sockets (geo), not by real distance; loss and congestion are not emulated "
                        "unless tc netem is added on Kali; user behaviour and days in the arena are compressed; the correlation-success rate "
                        "in the arena is taken from our own measured timing attack; small numbers of sites and visits; OnionSim is a "
                        "teaching implementation, not Tor (Part A shows how close it is).", body)]
    out_pdf.parent.mkdir(parents=True, exist_ok=True)
    SimpleDocTemplate(str(out_pdf), pagesize=A4, title="OnionLab report", leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=1.8 * cm).build(story)
    return out_pdf


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=ANALYSIS / "OnionLab_Report.pdf")
    args = ap.parse_args()
    print(build(args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
