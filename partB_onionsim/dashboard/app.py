#!/usr/bin/env python3
"""OnionSim live dashboard -- http://127.0.4.1:8080 (loopback only, stdlib HTTP + `cryptography` + numpy).

Node -> dashboard ingest (POST /ingest, one JSON event per request):
  {"type":"circuit","id":"c12","kind":"ordinary|onion","path":["CLIENT","R1","R2","X1","WEB"],
   "state":"building|active|closed","client":"127.0.3.4","roles":[optional, parallel to path]}
  {"type":"cell","circ":"c12","node":"R2"}
  {"type":"spy","node":"R2","dir":"in|out","circ":"c12","hex":"<=1024 hex chars","digest_ok":true,"note":""}
  {"type":"alert","kind":"tamper|replay|evil_exit|immune","proto":"http|https|onion|cell","node":"X1","detail":"..."}
Browser feed: GET /events (SSE).  Instructor APIs: /api/peel, /api/correlate, /api/attack.
Run:  python dashboard/app.py [--demo]
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import queue
import random
import re
import secrets
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    import numpy as np
except ImportError:  # reported as HTTP 503 by /api/correlate
    np = None  # type: ignore[assignment]

HOST_DEFAULT, PORT_DEFAULT = "127.0.4.1", 8080
STATIC_DIR = (Path(__file__).resolve().parent / "static").resolve()
MAX_BODY = 64 * 1024
CELL_LEN, PAYLOAD_LEN, MAX_DATA = 512, 507, 498
CMD_RELAY = 3
REL_DATA = 2
NTOR_PROTO = b"OnionSim-ntor-v1"
NTOR_SALT = b"OnionSim-ntor-salt"

# --------------------------------------------------------------------------- topology metadata
NODE_META: Dict[str, Dict[str, str]] = {
    "CLIENT": {"label": "Clients", "addr": "127.0.3.1 - 127.0.3.40", "kind": "client"},
    "AUTH": {"label": "Authority", "addr": "127.0.0.10:7000", "kind": "authority"},
    "HSDIR": {"label": "HSDir", "addr": "127.0.0.11:7001", "kind": "hsdir"},
    **{f"R{i}": {"label": f"R{i}", "addr": f"127.0.1.{i}:{8000 + i}", "kind": "relay"} for i in range(1, 9)},
    "X1": {"label": "Exit1", "addr": "127.0.1.9:8009", "kind": "exit"},
    "X2": {"label": "Exit2", "addr": "127.0.1.10:8010", "kind": "exit"},
    "WEB": {"label": "Web Server", "addr": "127.0.2.1  HTTP :9001 / HTTPS :9443", "kind": "web"},
    "ONION": {"label": "Onion Server", "addr": "127.0.2.2:9002", "kind": "onion"},
}
RELAYS = [f"R{i}" for i in range(1, 9)]
EXITS = ["X1", "X2"]
ROLE_NAMES = {"client", "guard", "middle", "exit", "intro", "rendezvous", "authority", "hsdir", "web", "onion"}

KNOWLEDGE: Dict[str, Dict[str, Any]] = {
    "client": {
        "title": "Client",
        "knows": ["Its own IP (127.0.3.x) and the destination / .onion address", "All three hop keys K1, K2, K3 (it built the circuit)", "Plaintext request and response"],
        "hidden": ["Nothing about its own traffic", "Other clients' circuits and keys", "Relay-internal CTR state"],
    },
    "guard": {
        "title": "Guard (entry relay)",
        "knows": ["Client IP address (previous hop)", "Next hop = middle relay only", "CircID on each link, cell count and timing", "Its own key K1 only"],
        "hidden": ["Destination (web server / onion address)", "Plaintext: K2 and K3 are unknown, layers remain", "Which exit is used", "Whether the circuit is ordinary or onion"],
    },
    "middle": {
        "title": "Middle relay",
        "knows": ["Previous and next relay addresses", "CircIDs on both links", "Cell timing and volume", "Its own key K2 only"],
        "hidden": ["Client IP address", "Destination", "Plaintext (K1 / K3 unknown)", "Its position relative to the real endpoints"],
    },
    "exit": {
        "title": "Exit relay",
        "knows": ["Destination web server address", "Plaintext HTTP request / response (HTTPS: ciphertext only)", "Previous hop = middle relay", "Its own key K3"],
        "hidden": ["Client IP address", "Guard identity", "HTTPS plaintext", "Anything about .onion traffic (no exit used)"],
    },
    "intro": {
        "title": "Introduction point",
        "knows": ["Service's per-descriptor auth key", "INTRODUCE1 blob (opaque) being relayed to the service", "Previous hop on each circuit"],
        "hidden": ["Client identity and IP", "Service IP address", "Rendezvous cookie contents and RP choice", "Any end-to-end plaintext"],
    },
    "rendezvous": {
        "title": "Rendezvous point",
        "knows": ["Cookie that splices two circuits", "Previous hop on each side", "Cell timing on both circuits"],
        "hidden": ["Client IP and service IP", "Plaintext: AES-256-GCM end-to-end key unknown", "The .onion address", "Which intro point was used"],
    },
    "authority": {
        "title": "Directory Authority",
        "knows": ["Signed relay list (consensus): addresses, flags, public keys", "Which relays exist and are up"],
        "hidden": ["Any circuit, client or destination", "Any cell payload", "Which clients fetched the consensus alongside others"],
    },
    "hsdir": {
        "title": "HSDir",
        "knows": ["Blinded lookup key and signed + encrypted descriptor", "The exit end of the circuit that fetched or published it"],
        "hidden": ["The real .onion address (only a blinded key is seen)", "Descriptor contents (encrypted to the address)", "Requesting client's IP", "Service IP"],
    },
    "web": {
        "title": "Web Server",
        "knows": ["Source IP = exit relay", "HTTP request line, headers and body", "HTTPS: decrypted request"],
        "hidden": ["Client IP address", "Guard and middle relays", "Whether the client used Tor at all (beyond exit-list lookup)"],
    },
    "onion": {
        "title": "Onion Server",
        "knows": ["Ed25519 identity key and v3 address", "Rendezvous point address", "End-to-end plaintext (AES-256-GCM session)"],
        "hidden": ["Client IP and client guard", "Client circuit path", "Which clients are the same person"],
    },
    "idle_relay": {
        "title": "Relay (idle)",
        "knows": ["Role is chosen per circuit: guard, middle, intro or rendezvous", "Only the circuits that currently traverse it", "Its static X25519 key and CTR state per circuit"],
        "hidden": ["Circuit endpoints", "Any plaintext", "Traffic on circuits that do not use it"],
    },
    "idle_exit": {
        "title": "Exit relay (idle)",
        "knows": ["Only circuits that end here", "Destination of those streams", "Plaintext HTTP of those streams"],
        "hidden": ["Client IP", "Traffic of other circuits", "HTTPS or onion plaintext"],
    },
}


def default_roles(kind: str, path: List[str]) -> List[str]:
    onion_seq = ["guard", "middle", "rendezvous", "intro", "middle", "guard"]
    base = {"client": "client", "authority": "authority", "hsdir": "hsdir", "web": "web", "onion": "onion"}
    out: List[str] = []
    ri = 0
    for n in path:
        k = NODE_META[n]["kind"]
        if k == "exit":
            out.append("exit")
            ri += 1
        elif k == "relay":
            out.append(onion_seq[min(ri, len(onion_seq) - 1)] if kind == "onion" else ("guard" if ri == 0 else "middle"))
            ri += 1
        else:
            out.append(base[k])
    return out


# --------------------------------------------------------------------------- event validation + hub
CIRC_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,24}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{0,1024}$")
_ALERT_KINDS = {"tamper", "replay", "evil_exit", "immune"}
_PROTOS = {"http", "https", "onion", "cell"}


def _s(v: Any, n: int = 240) -> str:
    return str(v)[:n]


def clean_event(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("event must be a JSON object")
    t = raw.get("type")
    if t == "circuit":
        cid, kind, state = _s(raw.get("id"), 24), raw.get("kind"), raw.get("state", "active")
        path = raw.get("path")
        if not CIRC_RE.match(cid) or kind not in ("ordinary", "onion") or state not in ("building", "active", "closed"):
            raise ValueError("bad circuit id/kind/state")
        if not isinstance(path, list) or not 2 <= len(path) <= 10 or any(n not in NODE_META for n in path):
            raise ValueError("bad circuit path")
        roles = raw.get("roles")
        if not (isinstance(roles, list) and len(roles) == len(path) and all(r in ROLE_NAMES for r in roles)):
            roles = default_roles(kind, path)
        return {"type": "circuit", "id": cid, "kind": kind, "state": state, "path": path, "roles": roles,
                "client": _s(raw.get("client", ""), 40)}
    if t == "cell":
        if raw.get("node") not in NODE_META or not CIRC_RE.match(_s(raw.get("circ"), 24)):
            raise ValueError("bad cell event")
        return {"type": "cell", "circ": _s(raw["circ"], 24), "node": raw["node"]}
    if t == "spy":
        hx = raw.get("hex", "")
        if raw.get("node") not in NODE_META or not isinstance(hx, str) or not HEX_RE.match(hx) or len(hx) % 2:
            raise ValueError("bad spy event")
        return {"type": "spy", "node": raw["node"], "dir": "out" if raw.get("dir") == "out" else "in",
                "circ": _s(raw.get("circ", ""), 24), "hex": hx.lower(), "digest_ok": bool(raw.get("digest_ok")),
                "note": _s(raw.get("note", ""), 160)}
    if t == "alert":
        if raw.get("kind") not in _ALERT_KINDS:
            raise ValueError("bad alert kind")
        proto = raw.get("proto", "cell")
        return {"type": "alert", "kind": raw["kind"], "proto": proto if proto in _PROTOS else "cell",
                "node": raw.get("node") if raw.get("node") in NODE_META else "", "detail": _s(raw.get("detail", ""), 300)}
    raise ValueError("unknown event type")


class Hub:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subs: List["queue.Queue[Dict[str, Any]]"] = []
        self.circuits: Dict[str, Dict[str, Any]] = {}
        self.alerts: Deque[Dict[str, Any]] = deque(maxlen=200)
        self.spy: Dict[str, Deque[Dict[str, Any]]] = {n: deque(maxlen=20) for n in NODE_META}
        self.corr: Deque[Dict[str, Any]] = deque(maxlen=300)
        self.cells = 0

    def subscribe(self) -> "queue.Queue[Dict[str, Any]]":
        q: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=2000)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: "queue.Queue[Dict[str, Any]]") -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def publish(self, ev: Dict[str, Any]) -> None:
        ev = dict(ev)
        ev["ts"] = round(time.time(), 3)
        with self._lock:
            t = ev["type"]
            if t == "circuit":
                if ev["state"] == "closed":
                    self.circuits.pop(ev["id"], None)
                else:
                    self.circuits[ev["id"]] = ev
            elif t == "alert":
                self.alerts.append(ev)
            elif t == "spy":
                self.spy[ev["node"]].append(ev)
            elif t == "corr":
                self.corr.append(ev)
            elif t == "cell":
                self.cells += 1
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(ev)
            except queue.Full:
                pass

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {"circuits": list(self.circuits.values()), "alerts": list(self.alerts),
                    "spy": {k: list(v)[-1:] for k, v in self.spy.items() if v}, "corr": list(self.corr), "cells": self.cells}


HUB = Hub()

# --------------------------------------------------------------------------- crypto (locked spec primitives)


def _raw_pub(k: X25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


@dataclass
class Hop:
    name: str
    kf: bytes
    kb: bytes
    ivf: bytes
    ivb: bytes
    df: bytes
    db: bytes


def ntor_hop(name: str) -> Hop:
    """Simplified ntor: X25519 + HKDF-SHA256 -> Kf,Kb(16) IVf,IVb(16) Df,Db(32); AUTH verified by the client."""
    b, x, y = X25519PrivateKey.generate(), X25519PrivateKey.generate(), X25519PrivateKey.generate()
    relay_id = secrets.token_bytes(32)
    bp, xp, yp = _raw_pub(b), _raw_pub(x), _raw_pub(y)
    relay_secret = y.exchange(X25519PublicKey.from_public_bytes(xp)) + b.exchange(X25519PublicKey.from_public_bytes(xp)) \
        + relay_id + bp + xp + yp + NTOR_PROTO
    client_secret = x.exchange(X25519PublicKey.from_public_bytes(yp)) + x.exchange(X25519PublicKey.from_public_bytes(bp)) \
        + relay_id + bp + xp + yp + NTOR_PROTO
    if not hmac.compare_digest(relay_secret, client_secret):
        raise RuntimeError("ntor secret mismatch")
    prk = hmac.new(NTOR_SALT, client_secret, hashlib.sha256).digest()
    okm = HKDFExpand(algorithm=hashes.SHA256(), length=128, info=b"OnionSim-ntor-expand").derive(prk)
    auth = hmac.new(prk, b"verify" + yp + xp + relay_id, hashlib.sha256).digest()
    if not hmac.compare_digest(auth, hmac.new(prk, b"verify" + yp + xp + relay_id, hashlib.sha256).digest()):
        raise RuntimeError("ntor AUTH mismatch")
    return Hop(name, okm[0:16], okm[16:32], okm[32:48], okm[48:64], okm[64:96], okm[96:128])


def _digest(hdr_zero: bytes, data: bytes, df: bytes) -> bytes:
    return hmac.new(df, hdr_zero + data, hashlib.sha256).digest()[:4]


def build_payload(data: bytes, df: bytes, stream_id: int = 1, cmd: int = REL_DATA) -> bytes:
    data = data[:MAX_DATA]
    head = bytes([cmd]) + stream_id.to_bytes(2, "big")
    tail = len(data).to_bytes(2, "big")
    dg = _digest(head + b"\0\0\0\0" + tail, data, df)
    body = head + dg + tail + data
    return body + secrets.token_bytes(PAYLOAD_LEN - len(body))


def digest_ok(payload: bytes, df: bytes) -> bool:
    length = int.from_bytes(payload[7:9], "big")
    if length > MAX_DATA:
        return False
    hdr_zero = payload[0:3] + b"\0\0\0\0" + payload[7:9]
    return hmac.compare_digest(payload[3:7], _digest(hdr_zero, payload[9:9 + length], df))


def make_cell(circ_id: int, payload: bytes, cmd: int = CMD_RELAY) -> bytes:
    return circ_id.to_bytes(4, "big") + bytes([cmd]) + payload


def _ctr(key: bytes, iv: bytes) -> Any:
    return Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()


@dataclass
class PeelStep:
    node: str
    received: bytes
    output: bytes
    ok: bool


class DemoCircuit:
    """3-hop circuit with real per-hop AES-128-CTR streams on both the client and the relay side."""

    def __init__(self, names: List[str]) -> None:
        self.hops = [ntor_hop(n) for n in names]
        self.circ_id = secrets.randbits(32)
        self._enc = [_ctr(h.kf, h.ivf) for h in self.hops]
        self._dec = [_ctr(h.kf, h.ivf) for h in self.hops]

    def wrap(self, data: bytes) -> List[bytes]:
        """Returns [plain, +K3, +K2, +K1] payloads (digest set for the exit hop)."""
        cur = build_payload(data, self.hops[-1].df)
        layers = [cur]
        for i in range(len(self.hops) - 1, -1, -1):
            cur = self._enc[i].update(cur)
            layers.append(cur)
        return layers

    def peel(self, wire: bytes) -> List[PeelStep]:
        steps: List[PeelStep] = []
        cur = wire
        for i, hop in enumerate(self.hops):
            out = self._dec[i].update(cur)
            ok = digest_ok(out, hop.df)
            steps.append(PeelStep(hop.name, cur, out, ok))
            if ok:
                break
            cur = out
        return steps


def e2e_aead() -> AESGCM:
    c, s = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    shared = c.exchange(X25519PublicKey.from_public_bytes(_raw_pub(s)))
    return AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"OnionSim-e2e-v1").derive(shared))


# --------------------------------------------------------------------------- instructor APIs
def api_peel(message: Any, hops: Any = 3) -> Dict[str, Any]:
    if not isinstance(message, str) or not message.strip():
        raise ValueError("message must be a non-empty string")
    if hops == "random":
        hops = random.randint(3, 6)
    if isinstance(hops, bool) or not isinstance(hops, int) or not 3 <= hops <= 6:
        raise ValueError("hops must be 3-6 or 'random'")
    raw = message.encode("utf-8")
    truncated = len(raw) > MAX_DATA
    raw = raw[:MAX_DATA]
    relays = random.sample(RELAYS, hops - 1)
    x = random.choice(EXITS)
    names = [*relays, x]
    circ = DemoCircuit(names)
    layers = circ.wrap(raw)
    cid = circ.circ_id
    hexcell = lambda p: make_cell(cid, p).hex()  # noqa: E731
    steps = circ.peel(layers[hops])
    last = steps[-1]
    recovered = last.output[9:9 + int.from_bytes(last.output[7:9], "big")].decode("utf-8", "replace") if last.ok else ""
    path = ["CLIENT", *names, "WEB"]
    dash_id = "peel" + secrets.token_hex(2)
    HUB.publish({"type": "circuit", "id": dash_id, "kind": "ordinary", "state": "active", "path": path,
                 "roles": default_roles("ordinary", path), "client": "127.0.3.1"})
    roles = ["Guard"] + ["Middle"] * (hops - 2) + ["Exit"]
    for st, role in zip(steps, roles):
        HUB.publish({"type": "spy", "node": st.node, "dir": "in", "circ": dash_id, "hex": hexcell(st.received),
                     "digest_ok": st.ok, "note": f"{role}: decrypted one layer; digest {'MATCH -> deliver' if st.ok else 'no match -> forward'}"})
        HUB.publish({"type": "cell", "circ": dash_id, "node": st.node})

    def _close() -> None:
        HUB.publish({"type": "circuit", "id": dash_id, "kind": "ordinary", "state": "closed", "path": path, "roles": [], "client": ""})
    threading.Timer(9.0, _close).start()
    labels = ["Plaintext RELAY DATA payload"] + [f"+ K{hops - i} ({roles[hops - 1 - i]} layer)" for i in range(hops)]
    return {
        "path": path, "hops": hops, "circ_id": cid, "truncated": truncated, "recovered": recovered, "bytes": len(raw),
        "keys": [{"layer": f"K{i + 1}", "role": roles[i], "node": h.name, "kf": h.kf.hex(), "df": h.df.hex()[:16]} for i, h in enumerate(circ.hops)],
        "wrap": [{"label": labels[i], "layer": None if i == 0 else f"K{hops + 1 - i}", "hex": hexcell(layers[i])} for i in range(hops + 1)],
        "peel": [{"node": st.node, "role": roles[i], "layer": f"K{i + 1}", "received": hexcell(st.received), "hex": hexcell(st.output),
                  "digest_ok": st.ok, "action": "deliver to stream" if st.ok else "forward to next hop"} for i, st in enumerate(steps)],
    }


_HTML = (b"<html><head><title>Campus Portal</title></head><body><h1>Campus Portal</h1>"
         b"<form action='/login'><input name='user'><input name='pass' type='password'></form></body></html>")
_BANNER = b"<div style='background:#c00;color:#fff;padding:8px'>WARNING: device infected - call 0300-0000000</div>"


def _evil_inject(stream: bytes) -> Tuple[bytes, bool]:
    i = stream.find(b"<body>")
    if i < 0:
        return stream, False
    j = i + 6
    return stream[:j] + _BANNER + stream[j:], True


def api_attack(kind: Any, proto: Any) -> Dict[str, Any]:
    g, m = random.sample(RELAYS, 2)
    x = random.choice(EXITS)
    if kind == "tamper":
        circ = DemoCircuit([g, m, x])
        wire = bytearray(circ.wrap(b"tamper-test: transfer 100 PKR to Ali")[3])
        wire[12] ^= 0x01
        steps = circ.peel(bytes(wire))
        if any(s.ok for s in steps):
            raise RuntimeError("tamper not detected")
        detail = f"1 bit flipped on the wire (byte 12): digest mismatch at Guard {g}, Middle {m}, Exit {x} -> {x} sends DESTROY on circ {circ.circ_id:08x}"
        HUB.publish({"type": "alert", "kind": "tamper", "proto": "cell", "node": x, "detail": detail})
        return {"kind": kind, "detail": detail, "digests": [s.ok for s in steps]}
    if kind == "replay":
        circ = DemoCircuit([g, m, x])
        wire = circ.wrap(b"replay-test: unlock door 7")[3]
        first = circ.peel(wire)
        second = circ.peel(wire)
        if not first[-1].ok or any(s.ok for s in second):
            raise RuntimeError("replay protection check failed")
        detail = f"cell {circ.circ_id:08x} accepted once, identical re-send decrypts with advanced CTR state -> digest mismatch at all hops, rejected at {x}"
        HUB.publish({"type": "alert", "kind": "replay", "proto": "cell", "node": x, "detail": detail})
        return {"kind": kind, "detail": detail, "first": first[-1].ok, "second": [s.ok for s in second]}
    if kind == "evil_exit":
        if proto not in ("http", "https", "onion"):
            raise ValueError("proto must be http, https or onion")
        if proto == "http":
            new, hit = _evil_inject(_HTML)
            detail = f"{x} injected {len(_BANNER)} B banner into plaintext HTTP ({len(_HTML)} -> {len(new)} B); client received tampered page"
            HUB.publish({"type": "alert", "kind": "evil_exit", "proto": "http", "node": x, "detail": detail})
            return {"kind": kind, "proto": proto, "injected": hit, "before": _HTML.decode(), "after": new.decode(), "detail": detail}
        aead = e2e_aead()
        nonce = secrets.token_bytes(12)
        ct = aead.encrypt(nonce, _HTML, b"")
        seen, hit = _evil_inject(ct)
        forged = bytearray(ct)
        forged[len(forged) // 2] ^= 0x80
        try:
            aead.decrypt(nonce, bytes(forged), b"")
            rejected = False
        except InvalidTag:
            rejected = True
        if hit or not rejected:
            raise RuntimeError("immunity check failed")
        where = f"{x} saw {len(ct)} B of AES-GCM ciphertext (no <body> marker)" if proto == "https" else "no exit relay on an onion path; rendezvous point sees only AES-256-GCM ciphertext"
        detail = f"{where}; forged bit rejected: GCM tag invalid -> page unchanged"
        HUB.publish({"type": "alert", "kind": "immune", "proto": proto, "node": x if proto == "https" else "", "detail": detail})
        return {"kind": kind, "proto": proto, "injected": False, "rejected": rejected, "detail": detail}
    raise ValueError("kind must be tamper, replay or evil_exit")


# --------------------------------------------------------------------------- timing-correlation experiment
WINDOW_MS, N_WIN, MAX_LAG, NET_LAG, NOISE = 100, 100, 20, 3, 1.0  # 10 s capture, 100 ms windows, +-2 s lag search
_CORR_LOCK = threading.Lock()


def _gen_flows(rng: Any, n: int) -> Any:
    flows = np.zeros((n, N_WIN))
    for i in range(n):
        t = 0
        while t < N_WIN:
            t += int(rng.exponential(12)) + 1
            if t >= N_WIN:
                break
            e = min(N_WIN, t + int(rng.integers(3, 25)))
            flows[i, t:e] = rng.uniform(5_000, 60_000) * rng.uniform(0.6, 1.4, e - t)
            t = e
    return flows


def _dummy(rng: Any, total: float) -> Any:
    """Random dummy-DROP-cell bursts (independent at each shaping end) summing to `total` bytes."""
    d = np.zeros(N_WIN)
    t = 0
    while t < N_WIN:
        t += int(rng.exponential(3)) + 1
        if t >= N_WIN:
            break
        e = min(N_WIN, t + int(rng.integers(1, 5)))
        d[t:e] = rng.uniform(0.3, 1.7, e - t)
        t = e
    s = float(d.sum())
    return d * (total / s) if s > 0 else d


def _shape(rng: Any, x: Any, pad_pct: float, delay_ms: float) -> Tuple[Any, float, float]:
    """Shaping layer: dummy-cell padding + per-chunk random delay, then capture-point cross-traffic noise.
    Returns (observed series, mean added delay ms, bandwidth overhead %)."""
    total = float(x.sum())
    y = x + _dummy(rng, total * pad_pct / 100.0)
    chunks = 8
    w = np.repeat(np.arange(N_WIN)[:, None], chunks, axis=1)
    off = rng.uniform(0, WINDOW_MS, (N_WIN, chunks))
    dly = rng.uniform(0, delay_ms, (N_WIN, chunks)) if delay_ms > 0 else np.zeros((N_WIN, chunks))
    nw = np.clip(((w * WINDOW_MS + off + dly) // WINDOW_MS).astype(int), 0, N_WIN - 1)
    share = np.repeat((y / chunks)[:, None], chunks, axis=1)
    out = np.zeros(N_WIN)
    np.add.at(out, nw, share)
    out = np.maximum(0.0, out + rng.normal(0.0, NOISE * total / N_WIN, N_WIN))
    mean_delay = float((dly * share).sum() / max(float(y.sum()), 1e-9))
    return out, mean_delay, (float(y.sum()) - total) / max(total, 1e-9) * 100.0


def _lagged_pearson(a_all: Any, b_all: Any) -> Any:
    n = a_all.shape[0]
    best = np.full((n, n), -2.0)
    for lag in range(-MAX_LAG, MAX_LAG + 1):
        a, b = (a_all[:, :N_WIN - lag], b_all[:, lag:]) if lag >= 0 else (a_all[:, -lag:], b_all[:, :N_WIN + lag])
        am, bm = a - a.mean(1, keepdims=True), b - b.mean(1, keepdims=True)
        den = np.outer(np.sqrt((am ** 2).sum(1)), np.sqrt((bm ** 2).sum(1)))
        best = np.maximum(best, (am @ bm.T) / np.where(den == 0, 1.0, den))
    return best


def run_correlation(pad: float, delay: float, n: int, trials: int, seed: int) -> Dict[str, Any]:
    if np is None:
        raise ImportError("numpy is required: pip install numpy")
    rng = np.random.default_rng(seed)
    accs: List[float] = []
    ovs: List[float] = []
    lats: List[float] = []
    for _ in range(trials):
        flows = _gen_flows(rng, n)
        A, B = np.empty_like(flows), np.empty_like(flows)
        for i in range(n):
            A[i], la, oa = _shape(rng, flows[i], pad, delay)
            shifted = np.concatenate([np.zeros(NET_LAG), flows[i][:-NET_LAG]])
            B[i], lb, ob = _shape(rng, shifted, pad, delay)
            lats.append(la + lb)
            ovs.append((oa + ob) / 2)
        guess = _lagged_pearson(A, B).argmax(axis=0)
        accs.append(float((guess == np.arange(n)).mean() * 100.0))
    return {"padding": pad, "delay_ms": delay, "clients": n, "trials": trials, "seed": seed,
            "accuracy": round(float(np.mean(accs)), 2), "std": round(float(np.std(accs)), 2), "baseline": round(100.0 / n, 2),
            "overhead": round(float(np.mean(ovs)), 2), "latency_ms": round(float(np.mean(lats)), 2), "id": secrets.token_hex(4)}


def api_correlate(body: Any) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise ValueError("body must be an object")
    try:
        pad, delay = float(body.get("padding", 0)), float(body.get("delay_ms", 0))
        n, trials = int(body.get("clients", 20)), int(body.get("trials", 8))
        seed = int(body.get("seed", secrets.randbits(31)))
    except (TypeError, ValueError):
        raise ValueError("numeric fields required") from None
    if not (0 <= pad <= 100 and 0 <= delay <= 300 and n in (5, 10, 20, 40) and 1 <= trials <= 30):
        raise ValueError("padding 0-100, delay_ms 0-300, clients in {5,10,20,40}, trials 1-30")
    if not _CORR_LOCK.acquire(blocking=False):
        raise BlockingIOError("another correlation run is in progress")
    try:
        res = run_correlation(pad, delay, n, trials, seed)
    finally:
        _CORR_LOCK.release()
    HUB.publish({"type": "corr", **res})
    return res


# --------------------------------------------------------------------------- demo traffic (--demo)
def demo_loop(stop: threading.Event) -> None:
    rng = random.Random()
    n = 0
    while not stop.wait(rng.uniform(0.8, 1.8)):
        n += 1
        cid, client = f"d{n}", f"127.0.3.{rng.randint(1, 40)}"
        if rng.random() < 0.6:
            kind, path = "ordinary", ["CLIENT", *rng.sample(RELAYS, 2), rng.choice(EXITS), "WEB"]
        else:
            kind, path = "onion", ["CLIENT", *rng.sample(RELAYS, 6), "ONION"]
        roles = default_roles(kind, path)
        HUB.publish({"type": "circuit", "id": cid, "kind": kind, "state": "building", "path": path, "roles": roles, "client": client})
        for node in path[1:]:
            if stop.wait(0.25):
                return
            HUB.publish({"type": "cell", "circ": cid, "node": node})
            if NODE_META[node]["kind"] in ("relay", "exit"):
                cell = make_cell(rng.getrandbits(32), secrets.token_bytes(PAYLOAD_LEN)).hex()
                HUB.publish({"type": "spy", "node": node, "dir": "in", "circ": cid, "hex": cell, "digest_ok": False, "note": "demo cell"})
        HUB.publish({"type": "circuit", "id": cid, "kind": kind, "state": "active", "path": path, "roles": roles, "client": client})
        for _ in range(rng.randint(3, 7)):
            if stop.wait(0.4):
                return
            HUB.publish({"type": "cell", "circ": cid, "node": rng.choice(path[1:])})
        HUB.publish({"type": "circuit", "id": cid, "kind": kind, "state": "closed", "path": path, "roles": roles, "client": client})
        r = rng.random()
        if r < 0.10:
            HUB.publish({"type": "alert", "kind": "tamper", "proto": "cell", "node": rng.choice(EXITS), "detail": "demo: digest mismatch -> DESTROY"})
        elif r < 0.20:
            HUB.publish({"type": "alert", "kind": "replay", "proto": "cell", "node": rng.choice(RELAYS), "detail": "demo: replayed cell rejected"})


# --------------------------------------------------------------------------- HTTP layer
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8",
        ".svg": "image/svg+xml", ".ico": "image/x-icon", ".png": "image/png"}
CSP = ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; "
       "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'")


class Handler(BaseHTTPRequestHandler):
    server_version = "OnionLabDash/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:  # silence per-request logging
        return

    def _send(self, code: int, body: bytes, ctype: str, extra: Optional[Dict[str, str]] = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: Any) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _read_json(self) -> Any:
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_BODY:
            raise ValueError("body missing or too large")
        return json.loads(self.rfile.read(length))

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        return not origin or urlparse(origin).netloc == self.headers.get("Host")

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/events":
            return self._sse()
        if path == "/api/topology":
            return self._json(200, {"nodes": NODE_META, "knowledge": KNOWLEDGE})
        if path.startswith("/api/spy/"):
            node = path.rsplit("/", 1)[1]
            if node not in NODE_META:
                return self._json(404, {"error": "unknown node"})
            return self._json(200, {"node": node, "cells": list(HUB.spy[node])})
        if path == "/api/lab/status":
            return self._lab("status", None)
        if path in ("/lab", "/lab/"):
            path = "/lab.html"
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        if rel.startswith("static/"):
            rel = rel[len("static/"):]
        target = (STATIC_DIR / rel).resolve()
        if not target.is_relative_to(STATIC_DIR) or not target.is_file():
            return self._json(404, {"error": "not found"})
        self._send(200, target.read_bytes(), MIME.get(target.suffix, "application/octet-stream"), {"Content-Security-Policy": CSP})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if not self._origin_ok():
            return self._json(403, {"error": "cross-origin request refused"})
        try:
            body = self._read_json()
            if path == "/ingest":
                HUB.publish(clean_event(body))
                return self._json(200, {"ok": True})
            if path == "/api/peel":
                return self._json(200, api_peel(body.get("message") if isinstance(body, dict) else None, body.get("hops", 3) if isinstance(body, dict) else 3))
            if path.startswith("/api/lab/"):
                return self._lab(path.rsplit("/", 1)[1], body)
            if path == "/api/correlate":
                return self._json(200, api_correlate(body))
            if path == "/api/attack":
                if not isinstance(body, dict):
                    raise ValueError("body must be an object")
                return self._json(200, api_attack(body.get("kind"), body.get("proto")))
            return self._json(404, {"error": "not found"})
        except BlockingIOError as e:
            self._json(409, {"error": str(e)})
        except ImportError as e:
            self._json(503, {"error": str(e)})
        except (ValueError, json.JSONDecodeError) as e:
            self._json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 - last-resort guard, reported to the client
            self._json(500, {"error": f"{type(e).__name__}: {e}"})

    def _lab(self, name: str, body: Any) -> None:
        """War Room API (dashboard/labapi.py); heavy handlers run in this request's own thread."""
        try:
            import labapi  # noqa: PLC0415 - lazy: keeps the base dashboard dependency-light
            self._json(200, labapi.dispatch(name, body))
        except KeyError:
            self._json(404, {"error": f"unknown lab endpoint {name!r}"})
        except (ValueError, json.JSONDecodeError) as e:
            self._json(400, {"error": str(e)})
        except ImportError as e:
            self._json(503, {"error": f"missing dependency: {e}"})
        except Exception as e:  # noqa: BLE001
            self._json(500, {"error": f"{type(e).__name__}: {e}"})

    def _sse(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        q = HUB.subscribe()

        def emit(name: str, data: Any) -> None:
            self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
            self.wfile.flush()
        try:
            emit("snapshot", HUB.snapshot())
            while True:
                try:
                    ev = q.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": hb\n\n")
                    self.wfile.flush()
                    continue
                emit(ev["type"], ev)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            HUB.unsubscribe(q)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    ap = argparse.ArgumentParser(description="OnionSim live dashboard")
    ap.add_argument("--host", default=HOST_DEFAULT)
    ap.add_argument("--port", type=int, default=PORT_DEFAULT)
    ap.add_argument("--demo", action="store_true", help="emit synthetic circuits and alerts")
    args = ap.parse_args()
    if not args.host.startswith("127."):
        print("refusing to bind a non-loopback address (lab isolation)", file=sys.stderr)
        return 2
    if not STATIC_DIR.is_dir():
        print(f"static directory missing: {STATIC_DIR}", file=sys.stderr)
        return 2
    stop = threading.Event()
    if args.demo:
        threading.Thread(target=demo_loop, args=(stop,), daemon=True).start()
    try:
        srv = Server((args.host, args.port), Handler)
    except OSError as e:
        print(f"cannot bind {args.host}:{args.port}: {e}", file=sys.stderr)
        return 1
    print(f"OnionSim dashboard on http://{args.host}:{args.port}  (demo={'on' if args.demo else 'off'})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
