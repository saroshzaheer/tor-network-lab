#!/usr/bin/env python3
"""Part A vs Part B, measured the same way: real Tor (Chutney) and OnionSim side by side.

Both systems are driven by the SAME client code through their SOCKS5 ports and reach the SAME lab web server
(127.0.2.1:9001, Part B's webserver).  Two measurements per system:

  latency  time-to-first-byte and total time for 50/100/250/500 KB downloads (N fetches each)
  WF       website fingerprinting: browser-like loads of multi-resource sites, packets sniffed on lo at the
           client <-> guard link (the classic WF attacker position), classified with the same kNN and MLP

Real Tor's client is found through Chutney's pid file; its guard connection is identified with `ss -tnp`.
Results go to partB_onionsim/analysis/partA.json and appear in the War Room and the PDF report.

Requirements: root (raw capture on lo), a running Chutney network whose client has a SocksPort, a running
OnionSim network (scripts/demo.py or run_all.py).  Everything stays on 127.0.0.0/8.

    sudo python3 partA_chutney/scripts/compare_with_partB.py --chutney-client-dir $CHUTNEY_DATA_DIR/nodes/011c \\
         --tor-socks 127.0.0.1:9011 --run-dir partB_onionsim/run
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[2]
PARTB = ROOT / "partB_onionsim"
sys.path.insert(0, str(PARTB))

import numpy as np  # noqa: E402

from attacker import fingerprint  # noqa: E402

WEB = ("127.0.2.1", 9001)
BLOBS = (50, 100, 250, 500)
_SO_TIMESTAMPNS = 35


def hostport(s: str) -> Tuple[str, int]:
    h, _, p = s.rpartition(":")
    if not h.startswith("127."):
        raise argparse.ArgumentTypeError(f"{s}: loopback (127.x) only")
    return h, int(p)


# ------------------------------------------------------------------ SOCKS5 + HTTP client (shared by both systems)
async def socks_http(proxy: Tuple[str, int], user: str, path: str, timeout: float = 60.0) -> Tuple[float, float, bytes]:
    t0 = time.monotonic()
    r, w = await asyncio.wait_for(asyncio.open_connection(*proxy), timeout)
    try:
        w.write(b"\x05\x01\x02")  # username/password auth: the username isolates circuits (Tor: IsolateSOCKSAuth)
        await w.drain()
        if await r.readexactly(2) != b"\x05\x02":
            raise ConnectionError("proxy refused user/pass auth")
        u = user.encode()
        w.write(b"\x01" + bytes([len(u)]) + u + b"\x01x")
        await w.drain()
        if (await r.readexactly(2))[1] != 0:
            raise ConnectionError("proxy auth failed")
        w.write(b"\x05\x01\x00\x01" + socket.inet_aton(WEB[0]) + struct.pack(">H", WEB[1]))
        await w.drain()
        rep = await asyncio.wait_for(r.readexactly(10), timeout)
        if rep[1] != 0:
            raise ConnectionError(f"SOCKS connect failed (code {rep[1]})")
        w.write(f"GET {path} HTTP/1.1\r\nHost: {WEB[0]}\r\nConnection: close\r\n\r\n".encode())
        await w.drain()
        first = await asyncio.wait_for(r.read(65536), timeout)
        ttfb = time.monotonic() - t0
        chunks = [first]
        while chunk := await asyncio.wait_for(r.read(65536), timeout):
            chunks.append(chunk)
        data = b"".join(chunks)
        return ttfb, time.monotonic() - t0, data.split(b"\r\n\r\n", 1)[-1]
    finally:
        w.close()


async def load_site(proxy: Tuple[str, int], user: str, site: str) -> None:
    _, _, html = await socks_http(proxy, user, f"/site/{site}")
    refs = [x.decode() for x in re.findall(rb'src="(/site/[^"]+)"', html)]
    for i in range(0, len(refs), 6):  # browser-like: up to 6 parallel requests
        await asyncio.gather(*[socks_http(proxy, user, ref) for ref in refs[i:i + 6]])


# ------------------------------------------------------------------ capture
class Sniffer:
    """(time, src, sport, dst, dport, payload_len) for every TCP segment with payload on lo."""

    def __init__(self) -> None:
        self.rows: List[Tuple[float, str, int, str, int, int]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self._sock.bind(("lo", 0))
        self._sock.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS, 1)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 << 20)
        self._sock.settimeout(0.1)
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                f, anc, _, addr = self._sock.recvmsg(70000, 256)
            except socket.timeout:
                continue
            except OSError:
                return
            if addr[2] == 4 or len(f) < 54 or f[12:14] != b"\x08\x00" or f[23] != 6:
                continue
            ihl = (f[14] & 15) * 4
            total = struct.unpack_from(">H", f, 16)[0]
            tcp = 14 + ihl
            plen = total - ihl - (f[tcp + 12] >> 4) * 4
            if plen <= 0:
                continue
            t = time.time()
            for lvl, typ, raw in anc:
                if lvl == socket.SOL_SOCKET and typ == _SO_TIMESTAMPNS:
                    s, ns = struct.unpack("@qq", raw[:16])
                    t = s + ns / 1e9
            sp, dp = struct.unpack_from(">HH", f, tcp)
            self.rows.append((t, socket.inet_ntoa(f[26:30]), sp, socket.inet_ntoa(f[30:34]), dp, plen))

    def stop(self) -> None:
        self._stop.set()
        self._t.join(1)
        self._sock.close()


def tor_client_conns(pid: int, or_ports: Sequence[int]) -> List[Tuple[int, int]]:
    """(local_port, remote_port) of the Tor client's connections to ORPorts (its guard links)."""
    out = subprocess.run(["ss", "-tnpH"], capture_output=True, text=True).stdout
    conns = []
    for line in out.splitlines():
        if f"pid={pid}," not in line:
            continue
        parts = line.split()
        local, peer = parts[3], parts[4]
        lp, pp = int(local.rsplit(":", 1)[1]), int(peer.rsplit(":", 1)[1])
        if pp in or_ports:
            conns.append((lp, pp))
    return conns


def to_trace(rows: Sequence[Tuple[float, int, int]], unit: int) -> Optional[Tuple[np.ndarray, np.ndarray]]:
    """Packets -> cell-direction sequence (one entry per `unit` bytes), as a WF attacker on the guard link sees it."""
    ts, ds = [], []
    for t, d, n in rows:
        for _ in range(max(1, round(n / unit))):
            ts.append(t)
            ds.append(d)
    if len(ds) < 8:
        return None
    t0 = ts[0]
    return np.array([t - t0 for t in ts]), np.array(ds)


# ------------------------------------------------------------------ measurements
def measure_latency(proxy: Tuple[str, int], n: int, tag: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for kb in BLOBS:
        ttfb, tot, errors = [], [], 0
        for i in range(n):
            try:
                a, b, body = asyncio.run(socks_http(proxy, f"{tag}-lat-{kb}-{i}", f"/blob/{kb}"))
                if len(body) == kb * 1024:
                    ttfb.append(a * 1000)
                    tot.append(b * 1000)
            except (OSError, asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
                errors += 1
                continue
        out[str(kb)] = {"n": len(tot), "errors": errors, "ttfb_ms_median": round(statistics.median(ttfb), 1) if ttfb else None,
                        "total_ms_median": round(statistics.median(tot), 1) if tot else None,
                        "total_ms_p90": round(float(np.percentile(tot, 90)), 1) if tot else None,
                        "throughput_kBps": round(kb * 1024 / 1000 / (statistics.median(tot) / 1000), 1) if tot else None}
    return out


def measure_wf(proxy: Tuple[str, int], loads: int, tag: str, link_filter: Any, unit: int, refresh: Any = None) -> Dict[str, Any]:
    base: Dict[str, List[Any]] = {s: [] for s in fingerprint.MONITORED_SITES}
    for rep in range(loads):
        for site in fingerprint.MONITORED_SITES:
            sn = Sniffer()
            t0 = time.time()
            try:
                asyncio.run(load_site(proxy, f"{tag}-wf-{site}-{rep}-{time.time_ns()}", site))
                ok = True
            except (OSError, asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
                ok = False
            time.sleep(0.3)
            sn.stop()
            if refresh:
                refresh()
            if not ok:
                continue
            rows = [(t, d, n) for (t, s, sp, dst, dp, n) in sn.rows if t >= t0 and (d := link_filter(s, sp, dst, dp))]
            tr = to_trace(rows, unit)
            if tr is not None:
                base[site].append(tr)
    base = {k: v for k, v in base.items() if len(v) >= 3}
    if len(base) < 2:
        return {"error": "not enough traces"}
    ev = fingerprint.evaluate(base, "none", np.random.default_rng(7), repeats=6)
    return {"accuracy": ev["accuracy"], "accuracy_mlp": ev["accuracy_mlp"], "baseline": ev["baseline"],
            "traces": sum(len(v) for v in base.values()), "classes": list(base),
            "mean_cells": round(float(np.mean([len(t[1]) for v in base.values() for t in v])), 1)}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--chutney-client-dir", type=Path, required=True, help="Chutney node dir of the client (has pid, torrc)")
    ap.add_argument("--tor-socks", type=hostport, default=("127.0.0.1", 9011))
    ap.add_argument("--or-ports", default="5000-5099", help="ORPort range of the Chutney relays")
    ap.add_argument("--onionsim-socks", type=hostport, default=("127.0.4.3", 9052), help="started here if not listening")
    ap.add_argument("--onionsim-client-index", type=int, default=37)
    ap.add_argument("--run-dir", type=Path, default=PARTB / "run")
    ap.add_argument("--latency-n", type=int, default=8)
    ap.add_argument("--wf-loads", type=int, default=8)
    ap.add_argument("--out", type=Path, default=PARTB / "analysis" / "partA.json")
    a = ap.parse_args(argv)
    a.run_dir = a.run_dir.resolve()
    if os.geteuid() != 0:
        print("needs root for the raw capture on lo (sudo)", file=sys.stderr)
        return 1
    pid = int((a.chutney_client_dir / "pid").read_text().strip())
    lo, hi = (int(x) for x in a.or_ports.split("-"))
    or_ports = list(range(lo, hi + 1))
    tor_version = subprocess.run(["tor", "--version"], capture_output=True, text=True).stdout.splitlines()[0]

    socks_proc = None
    try:
        socket.create_connection(a.onionsim_socks, 0.5).close()
    except OSError:
        socks_proc = subprocess.Popen([sys.executable, "-m", "onionsim.socks", "--host", a.onionsim_socks[0], "--port", str(a.onionsim_socks[1]),
                                       "--client-index", str(a.onionsim_client_index), "--authority-key-file", str(a.run_dir / "authority.key")],
                                      cwd=PARTB, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        for _ in range(40):
            try:
                socket.create_connection(a.onionsim_socks, 0.5).close()
                break
            except OSError:
                if socks_proc.poll() is not None:
                    raise SystemExit("OnionSim SOCKS proxy failed to start (is Part B running with this --run-dir?)")
                time.sleep(0.25)
        time.sleep(2)
    sim_ip = f"127.0.3.{a.onionsim_client_index}"
    try:
        results: Dict[str, Any] = {"source": "measured", "when": time.strftime("%Y-%m-%d %H:%M:%S"), "tor_version": tor_version}
        net_cfg = a.run_dir / "network.json"
        results["partB_network"] = json.loads(net_cfg.read_text()) if net_cfg.is_file() else {}
        results["partA_network"] = {"chutney_client": str(a.chutney_client_dir), "or_ports": a.or_ports,
                                    "relays": len(list(a.chutney_client_dir.parent.glob("0*"))) - 1}
        print("latency: real Tor ...", flush=True)
        results["latency"] = {"tor": measure_latency(a.tor_socks, a.latency_n, "tor")}
        print("latency: OnionSim ...", flush=True)
        results["latency"]["onionsim"] = measure_latency(a.onionsim_socks, a.latency_n, "sim")

        def tor_link(s: str, sp: int, d: str, dp: int) -> int:
            conns = TOR_CONNS
            if s == "127.0.0.1" and d == "127.0.0.1":
                if (sp, dp) in conns:
                    return 1
                if (dp, sp) in conns:
                    return -1
            return 0

        def sim_link(s: str, sp: int, d: str, dp: int) -> int:
            return 1 if s == sim_ip else -1 if d == sim_ip else 0

        def refresh_tor() -> None:
            TOR_CONNS.update(tor_client_conns(pid, or_ports))  # keep old ones: the capture may predate a close

        refresh_tor()
        print(f"WF: real Tor (guard links {sorted(TOR_CONNS)}) ...", flush=True)
        results["wf"] = {"tor": measure_wf(a.tor_socks, a.wf_loads, "tor", tor_link, 543, refresh_tor)}
        print("WF: OnionSim ...", flush=True)
        results["wf"]["onionsim"] = measure_wf(a.onionsim_socks, a.wf_loads, "sim", sim_link, 512)
        results["notes"] = ("Same SOCKS5/HTTP client, same web server and sites for both. Tor cells travel in TLS records "
                            "(~543 bytes per 514-byte cell); OnionSim cells are bare 512-byte TCP payloads. "
                            "Latency differences mostly reflect link emulation (Part B geo setting) and network size.")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(results, indent=1))
        print(json.dumps({k: results[k] for k in ("latency", "wf")}, indent=1))
        print(f"wrote {a.out}")
    finally:
        if socks_proc:
            socks_proc.terminate()
    return 0


TOR_CONNS: set = set()

if __name__ == "__main__":
    sys.exit(main())
