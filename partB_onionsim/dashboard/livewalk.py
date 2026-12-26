"""Live Packet Walk: a real circuit through the running OnionSim network, captured on ``lo`` and decrypted.

1. The dashboard acts as client 127.0.3.40 and builds a real circuit over the path the user chose (CREATE,
   EXTEND, BEGIN, DATA ... END, DESTROY), sending text, uploading or downloading a file from 127.0.2.1.
2. An AF_PACKET socket records every frame on ``lo`` meanwhile (kernel timestamps; needs root).
3. The relays' key log (run/keylog.jsonl, like SSLKEYLOGFILE) names the circuit ID on every link and each
   hop's keys, so every captured cell is decrypted exactly as the receiving relay did: forward layers peeled,
   digest recognised, backward layers added.
4. The UI replays these real frames one by one; ``pcap_b64`` opens in Wireshark with wireshark/onionsim.lua.

Nothing here is simulated: if a frame is shown it was on the wire.
"""
from __future__ import annotations

import asyncio
import base64
import collections
import hashlib
import json
import os
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from onionsim import keylog, topology
from onionsim.cells import CELL_LEN, CellCmd, RelayCmd, RelayPayload, recognize
from onionsim.client import (BufferedIO, ClientCircuit, ClientError, RelayInfo, build_request, fetch_consensus, http_roundtrip,
                             load_authority_pub)
from onionsim.crypto import HopCrypto, HopKeys, unwrap_layers

WALK_CLIENT_IP = "127.0.3.40"
WEB = ("127.0.2.1", 9001)
AUTH = ("127.0.0.10", 7000)
MAX_UPLOAD = 64 * 1024
_ETH_P_ALL = 0x0003
_SO_TIMESTAMPNS = 35
_PACKET_OUTGOING = 4
_WALK_LOCK = threading.Lock()


class WalkError(RuntimeError):
    pass


# ------------------------------------------------------------------ capture
class RawSniffer:
    """Records raw Ethernet frames on lo between the given IPs (one copy per packet, kernel time)."""

    def __init__(self, ips: Sequence[str], iface: str = "lo") -> None:
        self.ips = {socket.inet_aton(i) for i in ips}
        self.iface = iface
        self.frames: List[Tuple[int, bytes]] = []
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "RawSniffer":
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(_ETH_P_ALL))
        except PermissionError as exc:
            raise WalkError("live capture needs root (start the lab with sudo)") from exc
        sock.bind((self.iface, 0))
        sock.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32 * 1024 * 1024)
        sock.settimeout(0.1)
        self._sock = sock
        self._thread = threading.Thread(target=self._loop, daemon=True, name="walk-sniffer")
        self._thread.start()
        return self

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, anc, _f, addr = self._sock.recvmsg(70000, 256)
            except socket.timeout:
                continue
            except OSError:
                return
            if addr[2] == _PACKET_OUTGOING or len(data) < 34 or data[12:14] != b"\x08\x00" or data[23] != 6:
                continue
            if data[26:30] not in self.ips or data[30:34] not in self.ips:
                continue
            t_ns = time.time_ns()
            for level, typ, raw in anc:
                if level == socket.SOL_SOCKET and typ == _SO_TIMESTAMPNS and len(raw) >= 16:
                    sec, nsec = struct.unpack("@qq", raw[:16])
                    t_ns = sec * 1_000_000_000 + nsec
            self.frames.append((t_ns, bytes(data)))

    def stop(self) -> List[Tuple[int, bytes]]:
        self._stop.set()
        if self._thread:
            self._thread.join(1.0)
        if self._sock:
            self._sock.close()
        return self.frames


@dataclass
class Seg:
    idx: int
    t_ns: int
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    flags: int
    payload: bytes
    frame: bytes


def parse(frames: List[Tuple[int, bytes]]) -> List[Seg]:
    out: List[Seg] = []
    for t_ns, f in sorted(frames, key=lambda x: x[0]):
        off = 14
        ihl = (f[off] & 0x0F) * 4
        total = struct.unpack_from(">H", f, off + 2)[0]
        tcp = off + ihl
        sport, dport, seq = struct.unpack_from(">HHI", f, tcp)
        flags = f[tcp + 13]
        doff = (f[tcp + 12] >> 4) * 4
        out.append(Seg(len(out), t_ns, socket.inet_ntoa(f[off + 12:off + 16]), sport, socket.inet_ntoa(f[off + 16:off + 20]),
                       dport, seq, flags, f[tcp + doff:off + total], f))
    return out


def write_pcap(segs: Sequence[Seg]) -> bytes:
    out = [struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 1)]  # nanosecond pcap, Ethernet
    for s in segs:
        out.append(struct.pack("<IIII", s.t_ns // 1_000_000_000, s.t_ns % 1_000_000_000, len(s.frame), len(s.frame)) + s.frame)
    return b"".join(out)


# ------------------------------------------------------------------ cell extraction
@dataclass
class CellObs:
    seg: Seg            # segment in which the cell completed
    src: str
    sport: int
    dst: str
    dport: int
    raw: bytes          # 512 bytes as on the wire
    pos: int            # byte position in its TCP direction


def cells_on(segs: Sequence[Seg], src: str, dst: str, circ_id: int) -> List[CellObs]:
    """All 512-byte cells of ``circ_id`` sent src->dst, across every TCP connection between the two IPs."""
    want = circ_id.to_bytes(4, "big")
    flows: Dict[Tuple[int, int], List[Seg]] = collections.defaultdict(list)
    for s in segs:
        if s.src == src and s.dst == dst and s.payload:
            flows[(s.sport, s.dport)].append(s)
    found: List[CellObs] = []
    for (sport, dport), lst in flows.items():
        base = lst[0].seq  # earliest captured segment of this direction
        lst.sort(key=lambda s, b=base: (s.seq - b) % (1 << 32))
        buf = bytearray()
        ends: List[Tuple[int, Seg]] = []
        seen: set[int] = set()
        for s in lst:
            rel = (s.seq - base) % (1 << 32)
            if rel in seen or rel < len(buf) - len(s.payload) and rel + len(s.payload) <= len(buf):
                continue  # retransmission
            seen.add(rel)
            if rel > len(buf):
                buf += bytes(rel - len(buf))  # capture gap
            buf[rel:rel + len(s.payload)] = s.payload
            ends.append((rel + len(s.payload), s))
        best, score = None, 0
        for o in range(CELL_LEN):
            c = sum(1 for p in range(o, len(buf) - CELL_LEN + 1, CELL_LEN) if buf[p:p + 4] == want and 1 <= buf[p + 4] <= 4)
            if c > score:
                best, score = o, c
        if best is None:
            continue
        for p in range(best, len(buf) - CELL_LEN + 1, CELL_LEN):
            if buf[p:p + 4] != want:
                continue
            end = p + CELL_LEN
            seg = next(s for e, s in ends if e >= end)
            found.append(CellObs(seg, src, sport, dst, dport, bytes(buf[p:end]), p))
    found.sort(key=lambda c: (c.seg.t_ns, c.pos))
    return found


# ------------------------------------------------------------------ the real transfer
async def _transfer(path: List[RelayInfo], mode: str, text: str, filename: str, data: bytes, walk_id: str) -> Dict[str, Any]:
    circ = ClientCircuit(WALK_CLIENT_IP, "walk")
    t0 = time.monotonic()
    await circ.build(path)
    t_built = time.monotonic()
    try:
        stream = await circ.open_stream(f"{WEB[0]}:{WEB[1]}")
        bio = BufferedIO(stream)
        hdr = {"X-Walk-Id": walk_id}
        host = f"{WEB[0]}:{WEB[1]}"
        if mode == "text":
            req = build_request("POST", host, "/echo", hdr, text.encode("utf-8"))
        elif mode == "upload":
            req = build_request("POST", host, f"/upload?name={filename}", hdr, data)
        else:
            req = build_request("GET", host, f"/files/{filename}", hdr)
        resp = await http_roundtrip(bio, req, 60.0)
        await stream.close()
    finally:
        await circ.close()
    return {"circ_id": circ.circ_id, "status": resp.status, "body": resp.body, "headers": resp.headers, "request": req,
            "build_ms": (t_built - t0) * 1000, "ttfb_ms": resp.t_first * 1000, "total_ms": resp.t_total * 1000}


def _hop_crypto(k: Dict[str, str]) -> HopCrypto:
    return HopCrypto(HopKeys(**{n: bytes.fromhex(k[n]) for n in ("kf", "kb", "ivf", "ivb", "df", "db")}))


def _rp(p: Optional[RelayPayload]) -> Optional[Dict[str, Any]]:
    if p is None:
        return None
    try:
        name = RelayCmd(p.rel_cmd).name
    except ValueError:
        name = f"?{p.rel_cmd}"
    return {"cmd": p.rel_cmd, "cmd_name": name, "stream": p.stream_id, "digest": p.digest.hex(), "length": len(p.data),
            "data_hex": p.data.hex(), "data_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in p.data)}


def _outer(cmd: int) -> str:
    try:
        return CellCmd(cmd).name
    except ValueError:
        return f"?{cmd}"


def run_live_walk(run_dir: Path, names: Sequence[str], mode: str, text: str = "", filename: str = "", data: bytes = b"") -> Dict[str, Any]:
    if mode not in ("text", "upload", "download"):
        raise ValueError("mode must be text, upload or download")
    if not _WALK_LOCK.acquire(blocking=False):
        raise WalkError("another live walk is running; wait a moment")
    try:
        return _run(run_dir, list(names), mode, text, filename, data)
    finally:
        _WALK_LOCK.release()


def consensus(run_dir: Path) -> List[RelayInfo]:
    pub = load_authority_pub(None, run_dir / "authority.key")
    return asyncio.run(fetch_consensus(pub, AUTH))


def _run(run_dir: Path, names: List[str], mode: str, text: str, filename: str, data: bytes) -> Dict[str, Any]:
    kl = run_dir / "keylog.jsonl"
    if not kl.is_file():
        raise WalkError("relay key log missing: start the lab with run_all/demo (key log on by default)")
    relays = {r.nickname: r for r in consensus(run_dir)}
    if not 3 <= len(names) <= 6 or len(set(names)) != len(names):
        raise ValueError("path must be 3-6 distinct relays")
    if any(n not in relays for n in names):
        raise ValueError("relay not in the current consensus: " + ", ".join(n for n in names if n not in relays))
    if not relays[names[-1]].is_exit or any(relays[n].is_exit for n in names[:-1]):
        raise ValueError("path must be non-exit relays followed by one exit")
    if mode == "text":
        text = (text or "hello onion").strip()[:2000]
    elif mode == "upload":
        if not data:
            raise ValueError("choose a file to upload")
        if len(data) > MAX_UPLOAD:
            raise ValueError(f"upload limit is {MAX_UPLOAD // 1024} KB")
        filename = "".join(ch for ch in (filename or "upload.bin") if ch.isalnum() or ch in "._-")[:60] or "upload.bin"
    path = [relays[n] for n in names]
    ips = [WALK_CLIENT_IP, *[r.address for r in path], WEB[0]]
    walk_id = secrets.token_hex(6)
    t_start = time.time()
    sniffer = RawSniffer(ips).start()
    try:
        try:
            res = asyncio.run(_transfer(path, mode, text, filename, data, walk_id))
        except ClientError as exc:
            raise WalkError(f"the real circuit failed ({exc}). A relay on this path may be offline right now (churn): "
                            "refresh the consensus and pick another path") from None
        time.sleep(0.25 + 0.002 * len(res["body"]) / 498)  # let delayed links (geo) drain into the capture
    finally:
        frames = sniffer.stop()
    segs = parse(frames)
    hops = keylog.chain(kl, path[0].address, WALK_CLIENT_IP, res["circ_id"], since=t_start - 2)
    if len(hops) != len(path):
        raise WalkError(f"key log has {len(hops)}/{len(path)} hops for this circuit (relays started without key log?)")
    return analyse(segs, path, hops, res, mode, filename, walk_id, data)


# ------------------------------------------------------------------ analysis
def analyse(segs: List[Seg], path: List[RelayInfo], hops: List[Dict[str, Any]], res: Dict[str, Any], mode: str,
            filename: str, walk_id: str, data: bytes = b"") -> Dict[str, Any]:
    n = len(path)
    names = ["CLIENT", *[r.nickname for r in path], "WEB"]
    ips = [WALK_CLIENT_IP, *[r.address for r in path], WEB[0]]
    ports = [None, *[r.port for r in path], WEB[1]]
    link_ids = [h["in_id"] for h in hops]                     # circuit ID on link k (node k -> relay k)
    fwd = [cells_on(segs, ips[k], ips[k + 1], link_ids[k]) for k in range(n)]
    bwd = [cells_on(segs, ips[k + 1], ips[k], link_ids[k]) for k in range(n)]
    st_relay = [_hop_crypto(h["keys"]) for h in hops]
    st_client = [_hop_crypto(h["keys"]) for h in hops]
    ep = lambda c, a, b: ({"name": names[a], "ip": c.src, "port": c.sport}, {"name": names[b], "ip": c.dst, "port": c.dport})  # noqa: E731

    steps: List[Dict[str, Any]] = []
    cells: List[Dict[str, Any]] = []

    def new_cell(direction: str, cmd: str, label: str) -> int:
        cells.append({"i": len(cells), "dir": direction, "cmd": cmd, "label": label})
        return len(cells) - 1

    # ---- forward: relay k peels its layer; unrecognised cells continue on link k+1 in the same order
    fwd_out: List[List[Tuple[int, bytes]]] = [[] for _ in range(n + 1)]   # per link: (logical cell id, inner payload)
    for k in range(n):
        queue = collections.deque(fwd_out[k])
        for c in fwd[k]:
            cmd = c.raw[4]
            src, dst = ep(c, k, k + 1)
            step: Dict[str, Any] = {"dir": "fwd", "link": k, "src": src, "dst": dst, "wire": c.raw.hex(), "t_ns": c.seg.t_ns,
                                    "frame": c.seg.idx, "outer": _outer(cmd), "circ_on_link": link_ids[k], "tcp": False}
            if cmd == CellCmd.RELAY:
                cid = queue.popleft()[0] if k > 0 and queue else None
                inner = st_relay[k].fwd(c.raw[5:])
                rp = recognize(st_relay[k].keys.df, inner)
                step["layers_left"] = n - k
                if rp is not None:
                    if cid is None:
                        cid = new_cell("fwd", RelayCmd(rp.rel_cmd).name, "")
                    cells[cid]["cmd"] = _rp(rp)["cmd_name"]
                    cells[cid]["label"] = cells[cid]["label"] or f"for {names[k + 1]}"
                    step["rp"] = _rp(rp)
                    step["dec"] = (link_ids[k].to_bytes(4, "big") + bytes([CellCmd.RELAY]) + inner).hex()
                else:
                    if cid is None:
                        cid = new_cell("fwd", "RELAY", "")
                    if k + 1 < n:
                        fwd_out[k + 1].append((cid, inner))
                        step["after"] = (link_ids[k + 1].to_bytes(4, "big") + bytes([CellCmd.RELAY]) + inner).hex()
                step["cell"] = cid
            else:
                step["cell"] = new_cell("fwd", _outer(cmd), "handshake" if cmd == CellCmd.CREATE else "teardown")
                step["layers_left"] = 0
            steps.append(step)

    # ---- backward: relay k adds its layer; recognised under its own key = originated there
    origin_of: Dict[int, int] = {}
    for k in range(n - 1, -1, -1):
        incoming = collections.deque()
        if k + 1 < n:
            incoming = collections.deque([s["cell"] for s in steps if s["dir"] == "bwd" and s["link"] == k + 1 and s["outer"] == "RELAY"])
        for c in bwd[k]:
            cmd = c.raw[4]
            src, dst = ep(c, k + 1, k)
            step = {"dir": "bwd", "link": k, "src": src, "dst": dst, "wire": c.raw.hex(), "t_ns": c.seg.t_ns, "frame": c.seg.idx,
                    "outer": _outer(cmd), "circ_on_link": link_ids[k], "tcp": False}
            if cmd == CellCmd.RELAY:
                pre = st_relay[k].bwd(c.raw[5:])
                rp = recognize(st_relay[k].keys.db, pre)
                if rp is not None:
                    cid = new_cell("bwd", _rp(rp)["cmd_name"], f"from {names[k + 1]}")
                    origin_of[cid] = k
                    step["origin_plain"] = _rp(rp)
                else:
                    cid = incoming.popleft() if incoming else new_cell("bwd", "RELAY", "")
                step["cell"] = cid
                step["layers_left"] = origin_of.get(cid, k) - k + 1
            else:
                step["cell"] = new_cell("bwd", _outer(cmd), "handshake reply" if cmd == CellCmd.CREATED else "teardown")
                step["layers_left"] = 0
            steps.append(step)
    # client strips every layer of what reaches it (fresh client-side cipher state, same keys)
    for s in sorted((s for s in steps if s["dir"] == "bwd" and s["link"] == 0 and s["outer"] == "RELAY"), key=lambda s: (s["t_ns"], s["frame"])):
        origin, rp = unwrap_layers(st_client, bytes.fromhex(s["wire"])[5:])
        s["rp"] = _rp(rp)
        s["client_origin"] = names[origin + 1]
        cells[s["cell"]]["cmd"] = s["rp"]["cmd_name"]
    # relay k's view of a backward cell it receives = what it sends on link k-1
    by_cell_link = {(s["cell"], s["link"]): s for s in steps if s["dir"] == "bwd"}
    for s in steps:
        if s["dir"] == "bwd" and s["link"] > 0 and (s["cell"], s["link"] - 1) in by_cell_link:
            s["after"] = by_cell_link[(s["cell"], s["link"] - 1)]["wire"]

    # ---- exit <-> web: plaintext TCP (find the connection that carried our X-Walk-Id)
    exit_ip = ips[n]
    marker = f"X-Walk-Id: {walk_id}".encode()
    conn = next(((s.sport, s.dport) for s in segs if s.src == exit_ip and s.dst == WEB[0] and marker in s.payload), None)
    web_segs: List[Seg] = []
    if conn:
        web_segs = [s for s in segs if (s.src, s.sport, s.dst, s.dport) in ((exit_ip, conn[0], WEB[0], conn[1]), (WEB[0], conn[1], exit_ip, conn[0]))]
        for s in web_segs:
            up = s.src == exit_ip
            fl = s.flags
            kind = "SYN" if fl & 0x02 and not fl & 0x10 else "SYN/ACK" if fl & 0x02 else "FIN" if fl & 0x01 else "DATA" if s.payload else "ACK"
            if kind == "ACK":
                continue
            src = {"name": names[n] if up else "WEB", "ip": s.src, "port": s.sport}
            dst = {"name": "WEB" if up else names[n], "ip": s.dst, "port": s.dport}
            steps.append({"dir": "fwd" if up else "bwd", "link": n, "src": src, "dst": dst, "wire": s.payload.hex(), "t_ns": s.t_ns,
                          "frame": s.idx, "outer": "TCP", "tcp": True, "tcp_cmd": kind, "layers_left": 0,
                          "cell": new_cell("fwd" if up else "bwd", "TCP " + kind, "exit <-> website, plaintext")})
    steps.sort(key=lambda s: (s["t_ns"], s["frame"], s["link"] if s["dir"] == "fwd" else -s["link"]))
    t0 = steps[0]["t_ns"] if steps else 0
    for s in steps:
        s["t_ms"] = round((s.pop("t_ns") - t0) / 1e6, 3)
    used = {s["frame"] for s in steps}
    web_idx = {s.idx for s in web_segs}
    pcap_segs = [s for s in segs if s.idx in used or s.idx in web_idx or WALK_CLIENT_IP in (s.src, s.dst)]
    pcap_no = {s.idx: i + 1 for i, s in enumerate(pcap_segs)}
    for st in steps:
        st["pcap_no"] = pcap_no.get(st["frame"])

    body = res["body"]
    if mode == "text":
        try:
            echo = json.loads(body)
        except ValueError:
            echo = {}
        result: Dict[str, Any] = {"kind": "text", "sent": res["request"].split(b"\r\n\r\n", 1)[1].decode("utf-8", "replace"),
                                  "reply": json.dumps(echo)[:300], "server_saw_ip": echo.get("peer_ip")}
    elif mode == "upload":
        try:
            doc = json.loads(body)
        except ValueError:
            doc = {}
        result = {"kind": "upload", "name": filename, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                  "server_sha256": doc.get("sha256"), "match": doc.get("sha256") == hashlib.sha256(data).hexdigest(),
                  "server_saw_ip": doc.get("peer_ip")}
    else:
        result = {"kind": "download", "name": filename, "size": len(body), "status": res["status"],
                  "sha256": res["headers"].get("x-sha256", ""), "client_sha256": hashlib.sha256(body).hexdigest(),
                  "match": res["headers"].get("x-sha256", "") == hashlib.sha256(body).hexdigest(),
                  "file_b64": base64.b64encode(body).decode()}
    result.update(build_ms=round(res["build_ms"], 1), ttfb_ms=round(res["ttfb_ms"], 1), total_ms=round(res["total_ms"], 1))
    nodes = [{"name": names[i], "ip": ips[i], "port": ports[i], "country": topology.country_of(names[i] if i else "CLIENT")} for i in range(n + 2)]
    return {"live": True, "path": names, "hops": n, "circ_id": res["circ_id"], "link_circ_ids": link_ids, "cells": cells, "steps": steps,
            "nodes": nodes, "result": result, "frames_captured": len(segs), "frames_shown": len(used),
            "keys": [{"layer": f"K{i + 1}", "node": names[i + 1], "kf": h["keys"]["kf"], "df": h["keys"]["df"][:16]} for i, h in enumerate(hops)],
            "pcap_b64": base64.b64encode(write_pcap(pcap_segs)).decode(), "walk_id": walk_id, "file_name": filename}
