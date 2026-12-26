"""Packet Walk engine: real onion-layer crypto, step-by-step frames and a Wireshark-style dissection.

Used by the War Room (/api/lab/walk_*).  Every frame is produced with onionsim.crypto (ntor keys, AES-CTR layers,
HMAC digests); only the *transport* (who talks to whom on which port) is described from the OnionSim address plan.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from onionsim import crypto
from onionsim.cells import (CellCmd, MAX_RELAY_DATA, PAYLOAD_LEN, RelayCmd, RelayPayload)

RELAYS = [f"R{i}" for i in range(1, 9)]
EXITS = ["Exit1", "Exit2"]
WEB = ("127.0.2.1", 9001)
CLIENT_IP = "127.0.3.1"
MAX_UPLOAD = 6144
SIM_RUN_DIR = Path(os.environ.get("ONIONSIM_RUN_DIR", Path(__file__).resolve().parent.parent / "run"))


def addr(name: str) -> Tuple[str, int]:
    if name == "CLIENT":
        return CLIENT_IP, 40000 + int(hashlib.sha256(name.encode()).hexdigest()[:4], 16) % 20000
    if name == "WEB":
        return WEB
    if name.startswith("Exit"):
        k = int(name[4:])
        return f"127.0.1.{8 + k}", 8008 + k
    k = int(name[1:])
    return f"127.0.1.{k}", 8000 + k


def role_of(i: int, n: int) -> str:
    return "GUARD" if i == 0 else "EXIT" if i == n - 1 else "MIDDLE"


def catalog() -> Dict[str, bytes]:
    rnd = random.Random(7)
    text = ("QUARTERLY REPORT (CONFIDENTIAL)\n" + "".join(f"Region {i}: revenue {rnd.randint(100, 999)}k, churn {rnd.random() * 5:.2f}%\n" for i in range(18))).encode()
    csv = ("student,marks\n" + "".join(f"S{i:03d},{rnd.randint(40, 100)}\n" for i in range(120))).encode()
    return {"secret-report.txt": text, "grades.csv": csv, "logo.bin": bytes(rnd.getrandbits(8) for _ in range(2500))}


def validate_path(path: Any) -> List[str]:
    if not isinstance(path, list) or not 3 <= len(path) <= 6 or not all(isinstance(p, str) for p in path):
        raise ValueError("path must be a list of 3-6 relay names")
    if len(set(path)) != len(path):
        raise ValueError("a relay may appear only once in a path")
    if path[-1] not in EXITS or any(p not in RELAYS for p in path[:-1]):
        raise ValueError("path must be relays (R1-R8) followed by an exit (Exit1/Exit2)")
    return list(path)


class Circuit:
    """Client + relay halves of every hop, built with the real ntor handshake."""

    def __init__(self, names: Sequence[str]) -> None:
        self.names = list(names)
        self.circ_id = secrets.randbits(32)
        self.client: List[crypto.HopCrypto] = []
        self.relay: List[crypto.HopCrypto] = []
        for _ in names:
            node_id, onion = secrets.token_bytes(32), X25519PrivateKey.generate()
            st, x = crypto.client_init(node_id, crypto.raw_public(onion))
            reply, keys_r = crypto.relay_respond(node_id, onion, x)
            keys_c = crypto.client_finish(st, reply)
            self.client.append(crypto.HopCrypto(keys_c))
            self.relay.append(crypto.HopCrypto(keys_r))

    def cell(self, payload: bytes) -> bytes:
        return self.circ_id.to_bytes(4, "big") + bytes([CellCmd.RELAY]) + payload


def _name(cmd: int) -> str:
    try:
        return RelayCmd(cmd).name
    except ValueError:
        return f"?{cmd}"


def _rp(c: Optional[RelayPayload]) -> Optional[Dict[str, Any]]:
    if c is None:
        return None
    return {"cmd": c.rel_cmd, "cmd_name": _name(c.rel_cmd), "stream": c.stream_id, "digest": c.digest.hex(), "length": len(c.data),
            "data_hex": c.data.hex(), "data_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in c.data)}


def _endpoint(name: str) -> Dict[str, Any]:
    ip, port = addr(name)
    return {"name": name, "ip": ip, "port": port}


def run_walk(names: Sequence[str], mode: str, text: str = "", filename: str = "", data: bytes = b"") -> Dict[str, Any]:
    names = validate_path(list(names))
    n = len(names)
    circ = Circuit(names)
    nodes = ["CLIENT", *names, "WEB"]
    stream = 1
    steps: List[Dict[str, Any]] = []
    cells_meta: List[Dict[str, Any]] = []
    web_rx = b""      # bytes the web server received
    web_tx = b""      # bytes the web server answers with

    def add_cell(direction: str, cmd: int, payload: bytes, label: str) -> Tuple[Optional[bytes], bytes]:
        """Simulate one relay cell end to end; append one step per link. Returns (plain_at_end, extra)."""
        cid = len(cells_meta)
        cells_meta.append({"i": cid, "dir": direction, "cmd": _name(cmd), "label": label, "bytes": len(payload)})
        if direction == "fwd":
            wire = crypto.seal_and_wrap(circ.client, cmd, stream, payload)
            recognised: Optional[RelayPayload] = None
            for hop in range(n):
                steps.append({"cell": cid, "dir": "fwd", "link": hop, "src": _endpoint(nodes[hop]), "dst": _endpoint(nodes[hop + 1]),
                              "wire": circ.cell(wire).hex(), "layers_left": n - hop, "tcp": False})
                inner, cell = crypto.peel_layer(circ.relay[hop], wire)
                if cell is not None:
                    recognised = cell
                    steps[-1]["dec"] = circ.cell(inner).hex()
                    steps[-1]["rp"] = _rp(cell)
                    break
                wire = inner
            if recognised is None:
                raise RuntimeError("forward cell was not recognised by the exit")
            steps.append({"cell": cid, "dir": "fwd", "link": n, "src": _endpoint(nodes[n]), "dst": _endpoint("WEB"),
                          "wire": recognised.data.hex(), "layers_left": 0, "tcp": True, "tcp_cmd": _name(cmd)})
            return recognised.data, b""
        plain = payload
        steps.append({"cell": cid, "dir": "bwd", "link": n, "src": _endpoint("WEB"), "dst": _endpoint(nodes[n]),
                      "wire": plain.hex(), "layers_left": 0, "tcp": True, "tcp_cmd": _name(cmd)})
        pl = crypto.originate_backward(circ.relay[n - 1], cmd, stream, payload)
        for hop in range(n - 1, -1, -1):
            steps.append({"cell": cid, "dir": "bwd", "link": hop, "src": _endpoint(nodes[hop + 1]), "dst": _endpoint(nodes[hop]),
                          "wire": circ.cell(pl).hex(), "layers_left": n - hop, "tcp": False})
            if hop > 0:
                pl = crypto.relay_backward(circ.relay[hop - 1], pl)
        origin, cell = crypto.unwrap_layers(circ.client, pl)
        steps[-1]["dec"] = circ.cell(pl).hex()
        steps[-1]["rp"] = _rp(cell)
        steps[-1]["client_origin"] = nodes[origin + 1]
        return cell.data, b""

    def fwd(cmd: int, data: bytes, label: str) -> None:
        nonlocal web_rx
        got, _ = add_cell("fwd", cmd, data, label)
        if cmd == RelayCmd.DATA:
            web_rx += got or b""

    def bwd(cmd: int, data: bytes, label: str) -> bytes:
        got, _ = add_cell("bwd", cmd, data, label)
        return got or b""

    chunks = lambda b: [b[i:i + MAX_RELAY_DATA] for i in range(0, len(b), MAX_RELAY_DATA)] or [b""]  # noqa: E731
    dest = f"{WEB[0]}:{WEB[1]}".encode()
    fwd(RelayCmd.BEGIN, dest, "open stream to the website")
    bwd(RelayCmd.CONNECTED, b"", "stream is open")
    received = b""
    saved_name = filename
    if mode == "text":
        req = (text or "hello").encode("utf-8")[:2000]
        parts = chunks(req)
        for k, c in enumerate(parts):
            fwd(RelayCmd.DATA, c, f"your message {k + 1}/{len(parts)}")
        body = f"HTTP/1.1 200 OK\r\nContent-Length: {len(req)}\r\n\r\nechoed {len(req)} bytes".encode()
        for k, c in enumerate(chunks(body)):
            received += bwd(RelayCmd.DATA, c, "website reply")
        result = {"kind": "text", "sent": req.decode("utf-8", "replace"), "reply": body.decode("utf-8", "replace")}
    elif mode == "upload":
        if not data:
            raise ValueError("choose a file to upload")
        safe = "".join(ch for ch in (filename or "upload.bin") if ch.isalnum() or ch in "._-")[:40] or "upload.bin"
        saved_name = safe
        head = f"POST /upload?name={safe} HTTP/1.1\r\nHost: {WEB[0]}\r\nContent-Length: {len(data)}\r\n\r\n".encode()
        parts = chunks(head + data)
        for k, c in enumerate(parts):
            fwd(RelayCmd.DATA, c, f"file part {k + 1}/{len(parts)}")
        if web_rx != head + data:
            raise RuntimeError("upload corrupted in transit")
        body = f"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nX-Received: {len(data)}\r\nX-SHA256: {hashlib.sha256(data).hexdigest()[:16]}\r\n\r\n".encode()
        for c in chunks(body):
            received += bwd(RelayCmd.DATA, c, "website confirms upload")
        result = {"kind": "upload", "name": safe, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "server_sha256": hashlib.sha256(web_rx[len(head):]).hexdigest(),
                  "match": web_rx[len(head):] == data}
    elif mode == "download":
        files = catalog()
        if filename not in files:
            raise ValueError("unknown file")
        payload = files[filename]
        req = f"GET /files/{filename} HTTP/1.1\r\nHost: {WEB[0]}\r\n\r\n".encode()
        fwd(RelayCmd.DATA, req, "download request")
        resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n".encode() + payload
        parts = chunks(resp)
        for k, c in enumerate(parts):
            received += bwd(RelayCmd.DATA, c, f"file part {k + 1}/{len(parts)}")
        got = received.split(b"\r\n\r\n", 1)[1]
        result = {"kind": "download", "name": filename, "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(), "client_sha256": hashlib.sha256(got).hexdigest(),
                  "match": got == payload, "file_b64": base64.b64encode(got).decode()}
    else:
        raise ValueError("mode must be text, upload or download")
    bwd(RelayCmd.END, b"", "close stream")
    ends = [{"name": nm, **{k: v for k, v in _endpoint(nm).items() if k != "name"}} for nm in nodes]
    return {"path": nodes, "hops": n, "circ_id": circ.circ_id, "cells": cells_meta, "steps": steps, "nodes": ends, "result": result,
            "keys": [{"layer": f"K{i + 1}", "node": nm, "role": role_of(i, n), "kf": circ.client[i].keys.kf.hex(), "df": circ.client[i].keys.df.hex()[:16]} for i, nm in enumerate(names)],
            "truncated": False, "file_name": saved_name}


# ------------------------------------------------------------------ path candidates
def _lat(name: str) -> int:
    return 8 + int(hashlib.sha256(name.encode()).hexdigest()[:2], 16) % 38


def _bw(name: str) -> int:
    return 20 + int(hashlib.sha256(b"bw" + name.encode()).hexdigest()[:2], 16) % 80


def _bad_exits() -> List[str]:
    try:
        d = json.loads((SIM_RUN_DIR / "badexits.json").read_text())
        rows = d.get("exits", d if isinstance(d, list) else [])
        return [r["name"] for r in rows if isinstance(r, dict) and r.get("verdict", r.get("status", "ok")) not in ("ok", "clean")]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def candidate_paths(count: int = 5, seed: Optional[int] = None) -> List[Dict[str, Any]]:
    rnd = random.Random(seed)
    bad = _bad_exits()
    hop_plan = [3, 4, 5, 6] + [rnd.randint(3, 6) for _ in range(max(0, count - 4))]
    out: List[Dict[str, Any]] = []
    for idx, hops in enumerate(hop_plan[:count]):
        names = rnd.sample(RELAYS, hops - 1) + [rnd.choice(EXITS)]
        c = Circuit(names)
        cell = crypto.seal_and_wrap(c.client, RelayCmd.DATA, 1, b"path self-test")
        ok = False
        for i in range(len(names)):
            cell, rp = crypto.peel_layer(c.relay[i], cell)
            if rp is not None:
                ok = rp.data == b"path self-test"
                break
        link = [_lat(x) for x in names]
        out.append({"id": idx + 1, "path": names, "hops": hops, "selftest_ok": ok, "rtt_ms": 2 * (sum(link) + 6), "min_bw_mbit": min(_bw(x) for x in names),
                    "bad_exit": names[-1] in bad})
    return out
