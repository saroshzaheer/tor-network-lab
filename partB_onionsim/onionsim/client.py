"""OnionSim client: circuit builder, ordinary and onion modes, HTTP/TLS-over-circuit, and a
randomized multi-client burst-download traffic generator (clients 127.0.3.1-40).

Ordinary mode : Guard -> Middle -> Exit (3 relays); BEGIN 127.0.2.1:9001/9443 at the exit.
Onion mode    : descriptor fetch via HSDir (BEGIN_DIR), client circuit Guard -> Middle -> RP,
                INTRODUCE1 over a separate circuit to an introduction point, service circuit
                Guard' -> Middle' -> Extra' -> RP.  Six distinct relays carry the data path
                (client side G, M, RP; service side G', M', X').  The sealed INTRODUCE1 blob
                lists the client's G and M so the service can keep the two halves disjoint on
                an 8-relay network: a lab-only deviation from Tor that leaks the client's
                guard to the service.  No exit and no DNS are involved; the payload is HTTP
                inside AES-256-GCM end-to-end cells (E2ESession), opaque to every relay.

E2E cells are relay cells whose digest key is derived from (cookie | X | S).  The key is only
a framing check: confidentiality and integrity come from AES-GCM.

Usage:
  python -m onionsim.client --mode ordinary --clients 10 --duration 30 --authority-pub HEX
  python -m onionsim.client --mode onion --onion ADDR.onion --once --path /api/v1/info ...
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import logging
import os
import random
import secrets
import ssl
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional, Protocol, Sequence
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import linkem
from .cells import (
    MAX_RELAY_DATA,
    Cell,
    CellCmd,
    CellError,
    ProtocolError,
    RelayCmd,
    RelayPayload,
    drop_payload,
    read_cell,
    recognize,
    relay_cell,
    require_lab_address,
    rpc,
    seal_relay,
)
from .crypto import (
    CryptoError,
    DescriptorError,
    E2EError,
    E2ESession,
    HopCrypto,
    LayerError,
    client_finish,
    client_init,
    decrypt_descriptor,
    e2e_client_finish,
    e2e_client_init,
    hsdir_lookup_key,
    parse_onion_address,
    raw_public,
    seal_and_wrap,
    time_period,
    unwrap_layers,
    wrap_layers,
)
from .directory import DIR_HOST, DIR_PORT, verify_consensus
from .opsec import Finding, OpsecViolation, enforce, inspect_request, normalize_headers
from .relay import COOKIE_LEN, E2E_REPLY_LEN, pack_extend, parse_hostport
from .shaping import Shaper, shaping_requested
from .webserver import HTTP_PORT, HTTPS_PORT, WEB_HOST

log = logging.getLogger("onionsim.client")

CLIENT_PREFIX, MAX_CLIENTS = "127.0.3.", 40
CONNECT_TIMEOUT, BUILD_TIMEOUT, STREAM_TIMEOUT, HTTP_TIMEOUT = 5.0, 10.0, 10.0, 90.0
E2E_ORIGIN = -1
E2E_SID = 1
DESCRIPTOR_CACHE_SECONDS = 300
BLOB_SIZES_KB = (50, 100, 250, 500)
GUARD_LIFETIME_S = 120 * 86400  # pinned guards rotate after ~4 months (Tor: 2-3 months)
GUARD_MODES = ("sticky", "random")
MIN_HOPS, MAX_HOPS = 3, 6  # guard + (hops-2) middles + exit; 0 means 'random 3-6 per circuit'

# Optional cell-level observer (attacker/fingerprint.py --live): hook(+1 = cell sent, -1 = cell received).
TRACE_HOOK: Optional[Callable[[int], None]] = None


def parse_hops(v: Optional[str]) -> Optional[int]:
    if v is None:
        return None
    return 0 if str(v).lower() == "random" else int(v)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").lower() in ("1", "true", "yes", "on")


def _trace(direction: int) -> None:
    hook = TRACE_HOOK
    if hook is not None:
        hook(direction)


class ClientError(Exception):
    """Client-side failure (path selection, descriptor, HTTP)."""


class CircuitError(ClientError):
    """Circuit failed, was destroyed, or timed out."""


class StreamRefused(ClientError):
    """Exit or relay refused the stream."""


# ------------------------------------------------------------- consensus

@dataclass(frozen=True, slots=True)
class RelayInfo:
    nickname: str
    node_id: bytes
    address: str
    port: int
    onion_key: bytes
    flags: frozenset[str] = frozenset()
    bandwidth: int = 1000

    @classmethod
    def from_wire(cls, d: dict[str, Any]) -> "RelayInfo":
        try:
            return cls(str(d["nickname"]), bytes.fromhex(d["node_id"]), str(d["address"]), int(d["port"]),
                       bytes.fromhex(d["onion_key"]), frozenset(d.get("flags", [])),
                       max(1, int(d.get("bandwidth", 1000))))
        except (KeyError, TypeError, ValueError) as exc:
            raise ClientError(f"malformed relay entry: {exc}") from exc

    @property
    def is_exit(self) -> bool:
        return "Exit" in self.flags

    @property
    def endpoint(self) -> str:
        return f"{self.address}:{self.port}"


def load_authority_pub(hex_value: Optional[str], key_file: Optional[Path]) -> bytes:
    if hex_value:
        return bytes.fromhex(hex_value)
    if key_file is not None and key_file.exists():
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_file.read_text().strip()))
        return raw_public(key)
    if env := os.environ.get("ONIONSIM_AUTHORITY_PUB"):
        return bytes.fromhex(env)
    raise ClientError("authority public key required (--authority-pub, --authority-key-file "
                      "or ONIONSIM_AUTHORITY_PUB)")


async def fetch_consensus(authority_pub: bytes,
                          directory: tuple[str, int] = (DIR_HOST, DIR_PORT)) -> list[RelayInfo]:
    resp = await rpc(directory[0], directory[1], {"op": "GET_CONSENSUS"})
    if not resp.get("ok"):
        raise ClientError(f"directory error: {resp.get('error')}")
    body = verify_consensus(resp["consensus"], authority_pub)
    return [RelayInfo.from_wire(r) for r in body["relays"]]


# --------------------------------------------------------- sealed INTRODUCE

_INTRO_PLAIN = struct.Struct(">4sH20s32s20s32sB")


@dataclass(frozen=True, slots=True)
class IntroducePlain:
    rp_address: str
    rp_port: int
    rp_node_id: bytes
    rp_onion_key: bytes
    cookie: bytes
    client_x: bytes
    avoid: tuple[bytes, ...]


def pack_introduce(rp: RelayInfo, cookie: bytes, client_x: bytes, avoid: Sequence[bytes]) -> bytes:
    import socket
    if len(avoid) > 8:
        raise ClientError("too many avoid entries")
    return (_INTRO_PLAIN.pack(socket.inet_aton(rp.address), rp.port, rp.node_id, rp.onion_key,
                              cookie, client_x, len(avoid)) + b"".join(avoid))


def parse_introduce(data: bytes) -> IntroducePlain:
    import socket
    if len(data) < _INTRO_PLAIN.size:
        raise ClientError("short INTRODUCE plaintext")
    ip, port, nid, okey, cookie, x, n = _INTRO_PLAIN.unpack_from(data)
    rest = data[_INTRO_PLAIN.size:]
    if n > 8 or len(rest) != 20 * n:
        raise ClientError("bad avoid list")
    return IntroducePlain(socket.inet_ntoa(ip), port, nid, okey, cookie, x,
                          tuple(rest[i:i + 20] for i in range(0, len(rest), 20)))


def _introduce_key(shared: bytes, eph_pub: bytes, enc_pub: bytes) -> tuple[bytes, bytes]:
    km = HKDF(algorithm=hashes.SHA256(), length=44, salt=b"onionsim-introduce",
              info=eph_pub + enc_pub).derive(shared)
    return km[:32], km[32:]


def seal_introduce(enc_pub: bytes, plaintext: bytes) -> bytes:
    """X25519 sealed box to the service's intro encryption key: eph_pub(32) | GCM ciphertext."""
    eph = X25519PrivateKey.generate()
    eph_pub = raw_public(eph)
    key, nonce = _introduce_key(eph.exchange(X25519PublicKey.from_public_bytes(enc_pub)),
                                eph_pub, enc_pub)
    return eph_pub + AESGCM(key).encrypt(nonce, plaintext, eph_pub + enc_pub)


def open_introduce(enc_priv: X25519PrivateKey, blob: bytes) -> bytes:
    if len(blob) < 32 + 16:
        raise ClientError("short sealed INTRODUCE")
    eph_pub, enc_pub = blob[:32], raw_public(enc_priv)
    try:
        key, nonce = _introduce_key(enc_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub)),
                                    eph_pub, enc_pub)
        return AESGCM(key).decrypt(nonce, blob[32:], eph_pub + enc_pub)
    except Exception as exc:
        raise ClientError("INTRODUCE decryption failed") from exc


def e2e_digest_keys(cookie: bytes, client_pub: bytes, service_pub: bytes) -> tuple[bytes, bytes]:
    """(client->service, service->client) relay-cell digest keys for e2e cells."""
    km = HKDF(algorithm=hashes.SHA256(), length=64, salt=b"onionsim-e2e-digest",
              info=cookie + client_pub + service_pub).derive(b"onionsim-e2e-cells")
    return km[:32], km[32:]


# ---------------------------------------------------------------- circuits

@dataclass(slots=True)
class E2EState:
    session: E2ESession
    send_key: bytes
    recv_key: bytes


class ClientCircuit:
    """One client-originated circuit: TCP link to the first hop plus layered crypto."""

    def __init__(self, src_ip: str, label: str = "") -> None:
        self.src_ip, self.label = src_ip, label
        self.circ_id = secrets.randbelow(0xFFFFFFFF) + 1
        self.hops: list[HopCrypto] = []
        self.path: list[RelayInfo] = []
        self.e2e: Optional[E2EState] = None
        self.closed = False
        self.close_reason = ""
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._task: Optional[asyncio.Task[None]] = None
        self._drain_lock = asyncio.Lock()
        self._shaper: Optional[Shaper] = None
        self._created: Optional[asyncio.Future[bytes]] = None
        self._ctrl: asyncio.Queue[Optional[tuple[int, RelayPayload]]] = asyncio.Queue()
        self._streams: dict[int, asyncio.Queue[Optional[RelayPayload]]] = {}
        self._e2e_q: asyncio.Queue[Optional[RelayPayload]] = asyncio.Queue()
        self._next_sid = 1

    # -- building ----------------------------------------------------------

    async def build(self, path: Sequence[RelayInfo]) -> "ClientCircuit":
        if not path:
            raise CircuitError("empty path")
        try:
            first = path[0]
            require_lab_address(first.address)
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(first.address, first.port, local_addr=(self.src_ip, 0)),
                CONNECT_TIMEOUT)
            self._writer = linkem.wrap(self._writer, self.src_ip, first.address)
            self._task = asyncio.get_running_loop().create_task(self._read_loop())
            await self._create(first)
            for relay in path[1:]:
                await self._extend(relay)
            await self._start_shaper()
        except (OSError, asyncio.TimeoutError, CryptoError, CellError) as exc:
            await self.close()
            raise CircuitError(f"{self.label or 'circuit'} build failed: {exc!r}") from exc
        except CircuitError:
            await self.close()
            raise
        return self

    async def _create(self, relay: RelayInfo) -> None:
        state, x = client_init(relay.node_id, relay.onion_key)
        self._created = asyncio.get_running_loop().create_future()
        self._write(Cell(self.circ_id, CellCmd.CREATE, x + relay.node_id))
        await self._drain()
        reply = await asyncio.wait_for(self._created, BUILD_TIMEOUT)
        self.hops.append(HopCrypto(client_finish(state, reply)))
        self.path.append(relay)

    async def _extend(self, relay: RelayInfo) -> None:
        state, x = client_init(relay.node_id, relay.onion_key)
        await self.send_relay(RelayCmd.EXTEND, 0, pack_extend(relay.address, relay.port, relay.node_id, x))
        origin, p = await self.wait_ctrl({RelayCmd.EXTENDED}, BUILD_TIMEOUT)
        if origin != len(self.hops) - 1:
            raise CircuitError("EXTENDED from unexpected hop")
        self.hops.append(HopCrypto(client_finish(state, p.data)))
        self.path.append(relay)

    # -- raw send / receive -----------------------------------------------

    def _write(self, cell: Cell) -> None:
        if self.closed or self._writer is None or self._writer.is_closing():
            raise CircuitError(f"circuit closed: {self.close_reason or 'link down'}")
        if self._shaper is not None:
            self._shaper.submit_nowait(cell.pack())  # encrypted already; order == send order
        else:
            self._writer.write(cell.pack())
            _trace(1)

    async def _start_shaper(self) -> None:
        """Traffic shaping (shaping.py) once the circuit is built; no-op unless configured."""
        if not shaping_requested():
            return
        self._shaper = Shaper(self._shaped_send, self._make_drop, role=f"client {self.src_ip}")
        await self._shaper.start()

    async def _shaped_send(self, data: bytes) -> None:
        if self.closed or self._writer is None or self._writer.is_closing():
            raise CircuitError(f"circuit closed: {self.close_reason or 'link down'}")
        self._writer.write(data)
        _trace(1)
        await self._drain()

    def _make_drop(self) -> Optional[bytes]:
        if self.closed or not self.hops:
            return None
        n = len(self.hops)
        return relay_cell(self.circ_id, wrap_layers(self.hops, drop_payload(self.hops[n - 1].keys.df))).pack()

    async def _drain(self) -> None:
        if self._writer is None:
            return
        try:
            async with self._drain_lock:
                await self._writer.drain()
        except (ConnectionError, OSError) as exc:
            self._fail(f"link error: {exc!r}")
            raise CircuitError(self.close_reason) from exc

    async def send_relay(self, cmd: int, sid: int, data: bytes = b"", hop: int = -1) -> None:
        n = len(self.hops) if hop < 0 else hop + 1
        self._write(relay_cell(self.circ_id, seal_and_wrap(self.hops[:n], cmd, sid, data)))
        await self._drain()

    async def send_drop(self, hop: int = -1) -> None:
        """Send a DROP padding cell addressed to `hop` (default: last hop)."""
        n = len(self.hops) if hop < 0 else hop + 1
        self._write(relay_cell(self.circ_id, wrap_layers(self.hops[:n], drop_payload(self.hops[n - 1].keys.df))))
        await self._drain()

    async def send_e2e(self, cmd: int, sid: int, data: bytes) -> None:
        if self.e2e is None:
            raise CircuitError("no e2e session")
        self._write(relay_cell(self.circ_id, wrap_layers(self.hops, seal_relay(self.e2e.send_key, cmd, sid, data))))
        await self._drain()

    async def wait_ctrl(self, expect: set[RelayCmd], timeout: float) -> tuple[int, RelayPayload]:
        """Next control-plane cell whose command is in `expect`; END or closure raises."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                item = await asyncio.wait_for(self._ctrl.get(), max(0.01, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                raise CircuitError(f"timeout waiting for {sorted(c.name for c in expect)}") from None
            if item is None:
                self._ctrl.put_nowait(None)
                raise CircuitError(f"circuit closed: {self.close_reason}")
            origin, p = item
            if p.rel_cmd in expect:
                return item
            if p.rel_cmd == RelayCmd.END:
                raise CircuitError(f"refused (END reason {p.data[:1].hex() or '?'})")

    async def _read_loop(self) -> None:
        assert self._reader is not None
        reason = "link closed"
        try:
            while (cell := await read_cell(self._reader)) is not None:
                if cell.circ_id != self.circ_id:
                    continue
                _trace(-1)
                if cell.cmd == CellCmd.CREATED:
                    if self._created is not None and not self._created.done():
                        self._created.set_result(cell.payload[:64])
                elif cell.cmd == CellCmd.RELAY:
                    self._on_relay(cell.payload)
                elif cell.cmd == CellCmd.DESTROY:
                    reason = f"DESTROY reason {cell.payload[0]}"
                    break
        except (CellError, ConnectionError, OSError, asyncio.IncompleteReadError) as exc:
            reason = f"read error: {exc!r}"
        except CircuitError as exc:
            reason = str(exc)
        finally:
            self._fail(reason)

    def _on_relay(self, payload: bytes) -> None:
        try:
            if self.e2e is None:
                origin, p = unwrap_layers(self.hops, payload)
            else:
                origin, p = self._unwrap_e2e(payload)
        except LayerError:
            raise CircuitError("unrecognised backward cell (tamper or desync)") from None
        if p.rel_cmd == RelayCmd.DROP:  # shaping dummy from the exit/guard side: discard silently
            if self._shaper is not None:
                self._shaper.strip(p.rel_cmd)
            return
        if origin == E2E_ORIGIN:
            self._e2e_q.put_nowait(p)
        elif p.stream_id != 0 and p.rel_cmd in (RelayCmd.CONNECTED, RelayCmd.DATA, RelayCmd.END):
            if (q := self._streams.get(p.stream_id)) is not None:
                q.put_nowait(p)
        else:
            self._ctrl.put_nowait((origin, p))

    def _unwrap_e2e(self, payload: bytes) -> tuple[int, RelayPayload]:
        assert self.e2e is not None
        for idx, layer in enumerate(self.hops):
            payload = layer.bwd(payload)
            if (cell := recognize(layer.keys.db, payload)) is not None:
                return idx, cell
        if (cell := recognize(self.e2e.recv_key, payload)) is None:
            raise LayerError("cell recognised by no hop and not by the e2e layer")
        return E2E_ORIGIN, cell

    def _fail(self, reason: str) -> None:
        if self.closed:
            return
        self.closed, self.close_reason = True, reason
        if self._created is not None and not self._created.done():
            self._created.set_exception(CircuitError(reason))
        if self._shaper is not None:
            self._shaper.abort()
        self._ctrl.put_nowait(None)
        self._e2e_q.put_nowait(None)
        for q in self._streams.values():
            q.put_nowait(None)
        if self._writer is not None:
            with contextlib.suppress(OSError, RuntimeError):
                self._writer.close()

    async def close(self) -> None:
        if self._shaper is not None:
            shaper, self._shaper = self._shaper, None
            await shaper.stop(flush=not self.closed, timeout=1.0)  # flush queued cells, then DESTROY goes out directly
        if not self.closed and self._writer is not None and not self._writer.is_closing():
            with contextlib.suppress(OSError, CircuitError, RuntimeError):
                self._writer.write(Cell(self.circ_id, CellCmd.DESTROY, b"\x03").pack())
                await asyncio.wait_for(self._writer.drain(), 1.0)
        self._fail("closed locally")
        if self._task is not None and self._task is not asyncio.current_task():
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        if self._writer is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._writer.wait_closed(), 1.0)

    # -- streams -------------------------------------------------------------

    def _new_stream_queue(self) -> tuple[int, asyncio.Queue[Optional[RelayPayload]]]:
        sid, self._next_sid = self._next_sid, self._next_sid + 1
        q: asyncio.Queue[Optional[RelayPayload]] = asyncio.Queue()
        self._streams[sid] = q
        return sid, q

    async def _open(self, cmd: RelayCmd, data: bytes) -> "ClientStream":
        sid, q = self._new_stream_queue()
        try:
            await self.send_relay(cmd, sid, data)
            p = await asyncio.wait_for(q.get(), STREAM_TIMEOUT)
        except asyncio.TimeoutError:
            self._streams.pop(sid, None)
            raise CircuitError("timeout opening stream") from None
        if p is None:
            raise CircuitError(f"circuit closed: {self.close_reason}")
        if p.rel_cmd != RelayCmd.CONNECTED:
            self._streams.pop(sid, None)
            raise StreamRefused(f"stream refused (END reason {p.data[:1].hex() or '?'})")
        return ClientStream(self, sid, q)

    async def open_stream(self, target: str) -> "ClientStream":
        """BEGIN host:port at the last hop (an exit relay)."""
        return await self._open(RelayCmd.BEGIN, target.encode("ascii") + b"\0")

    async def open_dir_stream(self) -> "ClientStream":
        """BEGIN_DIR at the last hop: a stream to the HSDir."""
        return await self._open(RelayCmd.BEGIN_DIR, b"")


class ByteStream(Protocol):
    async def write(self, data: bytes) -> None: ...
    async def read(self) -> bytes: ...
    async def close(self) -> None: ...


class ClientStream:
    def __init__(self, circ: ClientCircuit, sid: int, q: asyncio.Queue[Optional[RelayPayload]]) -> None:
        self.circ, self.sid, self._q = circ, sid, q
        self._lock = asyncio.Lock()
        self.eof = False

    async def write(self, data: bytes) -> None:
        async with self._lock:
            for i in range(0, len(data), MAX_RELAY_DATA):
                await self.circ.send_relay(RelayCmd.DATA, self.sid, data[i:i + MAX_RELAY_DATA])

    async def read(self) -> bytes:
        """Next chunk of stream data; b'' at end of stream."""
        if self.eof:
            return b""
        p = await self._q.get()
        if p is None or p.rel_cmd == RelayCmd.END:
            self.eof = True
            return b""
        return p.data

    async def close(self) -> None:
        if not self.eof and not self.circ.closed:
            with contextlib.suppress(CircuitError):
                await self.circ.send_relay(RelayCmd.END, self.sid, bytes([4]))
        self.eof = True
        self.circ._streams.pop(self.sid, None)


class E2EStream:
    """HTTP byte stream over AES-256-GCM e2e cells through the rendezvous point."""

    def __init__(self, circ: ClientCircuit) -> None:
        self.circ = circ
        self._lock = asyncio.Lock()
        self.eof = False

    async def write(self, data: bytes) -> None:
        assert self.circ.e2e is not None
        async with self._lock:
            for i in range(0, len(data), 482 * 16):
                for ct in self.circ.e2e.session.encrypt_chunks(data[i:i + 482 * 16]):
                    await self.circ.send_e2e(RelayCmd.DATA, E2E_SID, ct)

    async def read(self) -> bytes:
        if self.eof:
            return b""
        p = await self.circ._e2e_q.get()
        if p is None or p.rel_cmd == RelayCmd.END:
            self.eof = True
            return b""
        assert self.circ.e2e is not None
        try:
            return self.circ.e2e.session.decrypt(p.data)
        except E2EError as exc:
            self.circ._fail("e2e authentication failed")
            raise CircuitError("e2e authentication failed") from exc

    async def close(self) -> None:
        if not self.eof and not self.circ.closed:
            with contextlib.suppress(CircuitError):
                await self.circ.send_e2e(RelayCmd.END, E2E_SID, b"")
        self.eof = True


# --------------------------------------------------------------- TLS / HTTP

class TLSStream:
    """TLS client running over any ByteStream using in-memory BIOs."""

    def __init__(self, stream: ByteStream, ctx: ssl.SSLContext, server_hostname: str) -> None:
        self._stream = stream
        self._in, self._out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self._obj = ctx.wrap_bio(self._in, self._out, server_hostname=server_hostname)
        self._eof = False

    async def _flush(self) -> None:
        if data := self._out.read():
            await self._stream.write(data)

    async def handshake(self) -> None:
        while True:
            try:
                self._obj.do_handshake()
                await self._flush()
                return
            except ssl.SSLWantReadError:
                await self._flush()
                chunk = await self._stream.read()
                if not chunk:
                    raise ClientError("connection closed during TLS handshake") from None
                self._in.write(chunk)

    async def write(self, data: bytes) -> None:
        self._obj.write(data)
        await self._flush()

    async def read(self) -> bytes:
        while not self._eof:
            try:
                return self._obj.read(65536)
            except ssl.SSLWantReadError:
                await self._flush()
                chunk = await self._stream.read()
                if chunk:
                    self._in.write(chunk)
                else:
                    self._in.write_eof()
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                self._eof = True
        return b""

    async def close(self) -> None:
        with contextlib.suppress(ssl.SSLError, ClientError, CircuitError):
            self._obj.unwrap()
            await self._flush()
        await self._stream.close()


def make_tls_context(ca_cert: Optional[Path]) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_cert is not None:
        ctx.load_verify_locations(cafile=str(ca_cert))
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


@dataclass(slots=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    t_first: float
    t_total: float


class BufferedIO:
    def __init__(self, io: ByteStream) -> None:
        self.io = io
        self.buf = bytearray()
        self.first_byte: Optional[float] = None

    async def _more(self) -> None:
        chunk = await self.io.read()
        if not chunk:
            raise ClientError("connection closed mid-response")
        if self.first_byte is None:
            self.first_byte = time.monotonic()
        self.buf += chunk

    async def read_until(self, sep: bytes, limit: int) -> bytes:
        while (i := self.buf.find(sep)) < 0:
            if len(self.buf) > limit:
                raise ClientError("response header too large")
            await self._more()
        out = bytes(self.buf[:i + len(sep)])
        del self.buf[:i + len(sep)]
        return out

    async def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            await self._more()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    async def read_all(self) -> bytes:
        with contextlib.suppress(ClientError):
            while True:
                await self._more()
        out = bytes(self.buf)
        self.buf.clear()
        return out


def build_request(method: str, host: str, path: str, headers: Optional[dict[str, str]] = None,
                  body: bytes = b"", keep_alive: bool = False) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "User-Agent: onionsim-client",
             "Accept: */*", "Accept-Encoding: identity",
             f"Connection: {'keep-alive' if keep_alive else 'close'}"]
    if body or method == "POST":
        lines.append(f"Content-Length: {len(body)}")
    lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


async def http_roundtrip(bio: BufferedIO, request: bytes, timeout: float = HTTP_TIMEOUT) -> HttpResponse:
    t0 = time.monotonic()
    bio.first_byte = None

    async def run() -> HttpResponse:
        await bio.io.write(request)
        head = (await bio.read_until(b"\r\n\r\n", 65536)).decode("latin-1").split("\r\n")
        parts = head[0].split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise ClientError(f"bad status line {head[0]!r}")
        headers = {}
        for line in head[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        if (clen := headers.get("content-length")) is not None:
            if not clen.isdigit() or int(clen) > 64 << 20:
                raise ClientError("bad content-length")
            body = await bio.read_exact(int(clen))
        else:
            body = await bio.read_all()
        now = time.monotonic()
        return HttpResponse(int(parts[1]), headers, body, (bio.first_byte or now) - t0, now - t0)

    try:
        return await asyncio.wait_for(run(), timeout)
    except asyncio.TimeoutError:
        raise ClientError("HTTP timeout") from None


async def dir_request(circ: ClientCircuit, msg: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
    """One framed JSON request/response with the HSDir over a BEGIN_DIR stream."""
    stream = await circ.open_dir_stream()
    try:
        raw = json.dumps(msg, separators=(",", ":")).encode()
        await stream.write(struct.pack(">I", len(raw)) + raw)
        bio = BufferedIO(stream)

        async def run() -> dict[str, Any]:
            (length,) = struct.unpack(">I", await bio.read_exact(4))
            if not 0 < length <= 65536:
                raise ClientError("bad HSDir response length")
            obj = json.loads(await bio.read_exact(length))
            if not isinstance(obj, dict):
                raise ClientError("bad HSDir response")
            return obj

        return await asyncio.wait_for(run(), timeout)
    except (asyncio.TimeoutError, ValueError) as exc:
        raise ClientError(f"HSDir exchange failed: {exc!r}") from exc
    finally:
        await stream.close()


# ------------------------------------------------------------------- client

class OnionConnection:
    """Established rendezvous connection to an onion service (keep-alive HTTP)."""

    def __init__(self, addr: str, circ: ClientCircuit) -> None:
        self.addr, self.circ = addr, circ
        self.stream = E2EStream(circ)
        self._bio = BufferedIO(self.stream)
        self._lock = asyncio.Lock()

    @property
    def alive(self) -> bool:
        return not self.circ.closed

    async def request(self, method: str, path: str, body: bytes = b"",
                      headers: Optional[dict[str, str]] = None, timeout: float = HTTP_TIMEOUT) -> HttpResponse:
        async with self._lock:
            req = build_request(method, self.addr, path, headers, body, keep_alive=True)
            return await http_roundtrip(self._bio, req, timeout)

    async def close(self) -> None:
        await self.stream.close()
        await self.circ.close()


class OnionClient:
    def __init__(self, src_ip: str, authority_pub: bytes, *, directory: tuple[str, int] = (DIR_HOST, DIR_PORT),
                 rng: Optional[random.Random] = None, ca_cert: Optional[Path] = None,
                 guard_mode: str = "sticky", guard_file: Optional[Path] = None, https_only: Optional[bool] = None,
                 opsec: Optional[str] = None, uniform_headers: Optional[bool] = None,
                 badexit_file: Optional[Path] = None, hops: Optional[int] = None) -> None:
        env_h = os.environ.get("ONIONSIM_HOPS")
        self.hops = hops if hops is not None else (0 if env_h == "random" else int(env_h) if env_h else MIN_HOPS)
        if self.hops != 0 and not MIN_HOPS <= self.hops <= MAX_HOPS:
            raise ClientError(f"hops must be {MIN_HOPS}-{MAX_HOPS} or 0 (random)")
        if guard_mode not in GUARD_MODES:
            raise ClientError(f"guard_mode must be one of {GUARD_MODES}")
        self.src_ip = require_lab_address(src_ip)
        self.guard_mode, self.guard_file = guard_mode, guard_file
        self.https_only = _env_flag("ONIONSIM_HTTPS_ONLY") if https_only is None else https_only
        self.opsec = (os.environ.get("ONIONSIM_OPSEC", "off") if opsec is None else opsec)
        self.uniform_headers = _env_flag("ONIONSIM_UNIFORM_HEADERS") if uniform_headers is None else uniform_headers
        env_bad = os.environ.get("ONIONSIM_BADEXIT_FILE")
        self.badexit_file = badexit_file or (Path(env_bad) if env_bad else None)
        self.last_findings: list[Finding] = []
        self.authority_pub, self.directory = authority_pub, directory
        self.rng = rng or random.SystemRandom()
        self.tls = make_tls_context(ca_cert)
        self.relays: list[RelayInfo] = []
        self.guard: Optional[RelayInfo] = None
        self.last_path: list[RelayInfo] = []
        self._ordinary: Optional[ClientCircuit] = None
        self._descriptors: dict[str, tuple[float, dict[str, Any]]] = {}

    async def bootstrap(self) -> None:
        self.relays = await fetch_consensus(self.authority_pub, self.directory)
        guards = [r for r in self.relays if not r.is_exit and "Guard" in r.flags]
        if not guards:
            raise ClientError("no guard relays in consensus")
        self.guard = self._load_guard(guards) or self._new_guard(guards)

    # -- guard pinning (Tor's defence against long-term profiling) -----------

    def _new_guard(self, guards: list[RelayInfo]) -> RelayInfo:
        (g,) = self.pick_relays(guards, 1)
        if self.guard_mode == "sticky" and self.guard_file is not None:
            self.guard_file.parent.mkdir(parents=True, exist_ok=True)
            self.guard_file.write_text(json.dumps({"node_id": g.node_id.hex(), "nickname": g.nickname,
                                                   "chosen": time.time()}))
        return g

    def _load_guard(self, guards: list[RelayInfo]) -> Optional[RelayInfo]:
        if self.guard_mode != "sticky" or self.guard_file is None or not self.guard_file.is_file():
            return None
        try:
            saved = json.loads(self.guard_file.read_text())
            if time.time() - float(saved["chosen"]) > GUARD_LIFETIME_S:
                return None
            return next((g for g in guards if g.node_id.hex() == saved["node_id"]), None)
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def current_guard(self) -> RelayInfo:
        """sticky: the pinned guard.  random: a fresh guard for every circuit (the profiling-prone behaviour)."""
        assert self.guard is not None
        if self.guard_mode == "sticky":
            return self.guard
        guards = [r for r in self.relays if not r.is_exit and "Guard" in r.flags]
        return self.pick_relays(guards, 1)[0]

    def bad_exits(self) -> set[str]:
        if self.badexit_file is None or not self.badexit_file.is_file():
            return set()
        try:
            data = json.loads(self.badexit_file.read_text())
            return set(data["bad"] if isinstance(data, dict) else data)
        except (OSError, ValueError, KeyError, TypeError):
            return set()

    # -- path selection ---------------------------------------------------

    def pick_relays(self, pool: list[RelayInfo], n: int, exclude: Sequence[RelayInfo] = ()) -> list[RelayInfo]:
        ids = {r.node_id for r in exclude}
        cand = sorted((r for r in pool if r.node_id not in ids), key=lambda r: r.nickname)
        if len(cand) < n:
            raise ClientError("not enough relays for path")
        # bandwidth-weighted sampling without replacement (Efraimidis-Spirakis), as Tor weights by consensus bw
        keyed = sorted(cand, key=lambda r: self.rng.random() ** (1.0 / r.bandwidth), reverse=True)
        return keyed[:n]

    def non_exits(self) -> list[RelayInfo]:
        return [r for r in self.relays if not r.is_exit]

    def ordinary_path(self, exit_nickname: Optional[str] = None) -> list[RelayInfo]:
        guard = self.current_guard()
        n = self.hops or self.rng.randint(MIN_HOPS, MAX_HOPS)
        middles = self.pick_relays(self.non_exits(), n - 2, [guard])
        bad = self.bad_exits()
        exits = [r for r in self.relays if r.is_exit and r.nickname not in bad]
        if exit_nickname is not None:
            exits = [r for r in self.relays if r.is_exit and r.nickname == exit_nickname]
        if not exits:
            raise ClientError("no usable exit relay (all exits flagged bad?)")
        (exit_,) = self.pick_relays(exits, 1)
        return [guard, *middles, exit_]

    # -- ordinary mode -----------------------------------------------------

    async def ordinary_circuit(self) -> ClientCircuit:
        if self._ordinary is None or self._ordinary.closed:
            for attempt in range(3):  # Tor retries failed builds on fresh paths
                path = self.ordinary_path()
                try:
                    self._ordinary = await ClientCircuit(self.src_ip, "ordinary").build(path)
                    break
                except CircuitError as exc:
                    if isinstance(exc.__cause__, OSError) and not isinstance(exc.__cause__, asyncio.TimeoutError):
                        self.guard_unreachable(path[0])
                    if attempt == 2:
                        raise
        self.last_path = self._ordinary.path
        return self._ordinary

    def guard_unreachable(self, relay: RelayInfo) -> None:
        """Like Tor's primary-guard list: when the pinned guard refuses connections, use another guard for this
        session (the pinned choice on disk is kept and retried after the next bootstrap)."""
        if self.guard is None or relay.node_id != self.guard.node_id:
            return
        others = [r for r in self.relays if not r.is_exit and "Guard" in r.flags and r.node_id != relay.node_id]
        if others:
            self.guard = self.pick_relays(others, 1)[0]

    async def fetch(self, url: str, method: str = "GET", body: bytes = b"",
                    headers: Optional[dict[str, str]] = None, timeout: float = HTTP_TIMEOUT) -> HttpResponse:
        """HTTP(S) request to the lab web server through Guard -> Middle -> Exit."""
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ClientError(f"unsupported URL {url!r}")
        if self.https_only and u.scheme == "http":
            raise ClientError("https-only: refusing plain HTTP (the exit relay could read and rewrite it)")
        if self.uniform_headers:
            headers = normalize_headers(headers)
        self.last_findings = inspect_request(method, url, headers, body)
        for f in self.last_findings:
            if f.level != "info":
                log.warning("opsec %s %s: %s", f.level, f.code, f.message)
        enforce(self.opsec, self.last_findings)
        port = u.port or (HTTPS_PORT if u.scheme == "https" else HTTP_PORT)
        circ = await self.ordinary_circuit()
        stream = await circ.open_stream(f"{u.hostname}:{port}")
        io: ByteStream = stream
        try:
            if u.scheme == "https":
                io = TLSStream(stream, self.tls, u.hostname)
                await asyncio.wait_for(io.handshake(), STREAM_TIMEOUT)  # type: ignore[attr-defined]
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            req = build_request(method, f"{u.hostname}:{port}", path, headers, body)
            return await http_roundtrip(BufferedIO(io), req, timeout)
        finally:
            with contextlib.suppress(Exception):
                await io.close()

    # -- onion mode --------------------------------------------------------

    async def hsdir_circuit(self) -> ClientCircuit:
        assert self.guard is not None
        middle, last = self.pick_relays(self.non_exits(), 2, [self.guard])
        return await ClientCircuit(self.src_ip, "hsdir").build([self.guard, middle, last])

    async def get_descriptor(self, addr: str) -> dict[str, Any]:
        pub = parse_onion_address(addr)
        cached = self._descriptors.get(addr)
        if cached is not None and cached[0] > time.time():
            return cached[1]
        base = time_period()
        for period in (base, base + 1, base - 1):
            circ = await self.hsdir_circuit()
            try:
                resp = await dir_request(circ, {"op": "GET", "key": hsdir_lookup_key(pub, period).hex()})
            finally:
                await circ.close()
            if resp.get("ok"):
                body = decrypt_descriptor(resp["descriptor"], addr)
                if not isinstance(body.get("intro_points"), list) or not body["intro_points"]:
                    raise DescriptorError("descriptor has no introduction points")
                self._descriptors[addr] = (time.time() + DESCRIPTOR_CACHE_SECONDS, body)
                return body
        raise ClientError(f"descriptor for {addr} not found at the HSDir")

    async def connect_onion(self, addr: str) -> OnionConnection:
        """Descriptor fetch, rendezvous setup, introduction, e2e handshake."""
        assert self.guard is not None
        pub = parse_onion_address(addr)
        desc = await self.get_descriptor(addr)
        try:
            enc_pub = bytes.fromhex(desc["enc_key"])
        except (KeyError, ValueError) as exc:
            raise DescriptorError("descriptor lacks enc_key") from exc
        middle, rp = self.pick_relays(self.non_exits(), 2, [self.guard])
        rp_circ = await ClientCircuit(self.src_ip, "rendezvous").build([self.guard, middle, rp])
        self.last_path = rp_circ.path
        intro_circ: Optional[ClientCircuit] = None
        try:
            cookie = os.urandom(COOKIE_LEN)
            await rp_circ.send_relay(RelayCmd.ESTABLISH_RENDEZVOUS, 0, cookie)
            await rp_circ.wait_ctrl({RelayCmd.RENDEZVOUS_ESTABLISHED}, BUILD_TIMEOUT)
            priv, x = e2e_client_init()
            reply: Optional[bytes] = None
            points = list(desc["intro_points"])
            self.rng.shuffle(points)
            for ip in points:
                intro_circ = None
                try:
                    info = RelayInfo(str(ip["nickname"]), bytes.fromhex(ip["node_id"]), str(ip["address"]),
                                     int(ip["port"]), bytes.fromhex(ip["onion_key"]), frozenset())
                    (middle2,) = self.pick_relays(self.non_exits(), 1, [self.guard, info])
                    intro_circ = await ClientCircuit(self.src_ip, "intro").build([self.guard, middle2, info])
                    plain = pack_introduce(rp, cookie, x, [self.guard.node_id, middle.node_id])
                    body = await self._pow_body(desc.get("pow"), seal_introduce(enc_pub, plain))
                    await intro_circ.send_relay(RelayCmd.INTRODUCE1, 0, bytes.fromhex(ip["auth_key"]) + body)
                    reply = await self._await_rendezvous2(rp_circ, intro_circ)
                except (CircuitError, KeyError, ValueError, ClientError) as exc:
                    log.info("introduction via %s failed: %s", ip.get("nickname"), exc)
                finally:
                    if intro_circ is not None:
                        await intro_circ.close()
                if reply is not None:
                    break
            if reply is None or len(reply) != E2E_REPLY_LEN:
                raise ClientError("no introduction point completed the rendezvous")
            session = e2e_client_finish(priv, reply, pub)
            c2s, s2c = e2e_digest_keys(cookie, x, reply[:32])
            rp_circ.e2e = E2EState(session, c2s, s2c)
            return OnionConnection(addr, rp_circ)
        except BaseException:
            await rp_circ.close()
            raise

    last_pow: Optional[dict[str, Any]] = None
    pow_boost: int = 0          # extra effort bits a retrying client adds (Tor clients raise effort on failure)

    async def _pow_body(self, pow_desc: Any, sealed: bytes) -> bytes:
        """Solve the descriptor's suggested proof-of-work (if any) for this introduction."""
        self.last_pow = None
        if not isinstance(pow_desc, dict):
            return sealed
        try:
            seed, bits = bytes.fromhex(str(pow_desc["seed"])), int(pow_desc["effort"]) + self.pow_boost
        except (KeyError, ValueError, TypeError):
            return sealed
        if not 0 < bits <= 22 or len(seed) != 16:
            return sealed
        from . import pow as powmod
        t0 = time.perf_counter()
        body, hashes = await asyncio.get_running_loop().run_in_executor(None, powmod.attach, seed, bits, sealed)
        self.last_pow = {"effort": bits, "hashes": hashes, "solve_ms": round((time.perf_counter() - t0) * 1000, 1)}
        return body

    @staticmethod
    async def _await_rendezvous2(rp_circ: ClientCircuit, intro_circ: ClientCircuit) -> bytes:
        loop = asyncio.get_running_loop()
        t_rend = loop.create_task(rp_circ.wait_ctrl({RelayCmd.RENDEZVOUS2}, 15.0))
        t_intro = loop.create_task(intro_circ.wait_ctrl(set(), 15.0))  # only END/closure can complete it
        try:
            done, _ = await asyncio.wait({t_rend, t_intro}, return_when=asyncio.FIRST_COMPLETED)
            if t_rend in done:
                return t_rend.result()[1].data
            t_intro.result()
            raise CircuitError("introduction circuit ended")
        finally:
            for t in (t_rend, t_intro):
                t.cancel()
            await asyncio.gather(t_rend, t_intro, return_exceptions=True)

    # -- housekeeping --------------------------------------------------------

    async def reset(self) -> None:
        if self._ordinary is not None:
            await self._ordinary.close()
            self._ordinary = None

    async def shutdown(self) -> None:
        await self.reset()


# --------------------------------------------------------- traffic generator

@dataclass(frozen=True, slots=True)
class BurstProfile:
    think_mean: float = 2.0
    min_files: int = 1
    max_files: int = 4
    gap_max: float = 0.3
    sizes_kb: tuple[int, ...] = BLOB_SIZES_KB


class TruthLog:
    """Append-only JSONL ground truth for the attacker scorer."""

    def __init__(self, path: Optional[Path]) -> None:
        self._fh = open(path, "a", buffering=1, encoding="utf-8") if path else None

    def write(self, rec: dict[str, Any]) -> None:
        if self._fh is not None:
            self._fh.write(json.dumps(rec, separators=(",", ":")) + "\n")

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()


@dataclass(slots=True)
class RunConfig:
    mode: str
    authority_pub: bytes
    duration: float
    seed: int
    profile: BurstProfile
    truth: TruthLog
    directory: tuple[str, int] = (DIR_HOST, DIR_PORT)
    scheme: str = "http"
    onion: Optional[str] = None
    ca_cert: Optional[Path] = None


async def client_session(index: int, cfg: RunConfig) -> dict[str, int]:
    """One simulated user: random think time, then a burst of 1-4 blob downloads."""
    src = f"{CLIENT_PREFIX}{index}"
    rng = random.Random(f"onionsim-{cfg.seed}-{index}")
    client = OnionClient(src, cfg.authority_pub, directory=cfg.directory,
                         rng=random.Random(rng.random()), ca_cert=cfg.ca_cert)
    stats = {"ok": 0, "fail": 0, "bytes": 0}
    conn: Optional[OnionConnection] = None
    await asyncio.sleep(rng.uniform(0.0, 1.0))
    await client.bootstrap()
    assert client.guard is not None
    cfg.truth.write({"event": "client", "client": src, "mode": cfg.mode, "t": time.time(),
                     "guard": client.guard.endpoint})
    t_end = time.monotonic() + cfg.duration
    try:
        while time.monotonic() < t_end:
            await asyncio.sleep(min(rng.expovariate(1.0 / cfg.profile.think_mean),
                                    max(0.0, t_end - time.monotonic())))
            for _ in range(rng.randint(cfg.profile.min_files, cfg.profile.max_files)):
                if time.monotonic() >= t_end:
                    break
                kb = rng.choice(cfg.profile.sizes_kb)
                rec: dict[str, Any] = {"event": "transfer", "client": src, "mode": cfg.mode, "kb": kb,
                                       "t_start": time.time()}
                try:
                    if cfg.mode == "ordinary":
                        resp = await client.fetch(f"{cfg.scheme}://{WEB_HOST}:"
                                                  f"{HTTPS_PORT if cfg.scheme == 'https' else HTTP_PORT}/blob/{kb}")
                        rec["path"] = [r.nickname for r in client.last_path]
                        rec["guard"] = client.last_path[0].endpoint
                        rec["exit"] = client.last_path[-1].endpoint
                    else:
                        assert cfg.onion is not None
                        if conn is None or not conn.alive:
                            conn = await client.connect_onion(cfg.onion)
                            rec["path"] = [r.nickname for r in client.last_path]
                            rec["guard"] = client.last_path[0].endpoint
                        resp = await conn.request("GET", f"/blob/{kb}")
                    ok = (resp.status == 200 and len(resp.body) == kb * 1024
                          and hashlib.sha256(resp.body).hexdigest() == resp.headers.get("x-blob-sha256"))
                    rec.update(ok=ok, status=resp.status, bytes=len(resp.body), t_end=time.time(),
                               ttfb=round(resp.t_first, 4))
                    stats["ok" if ok else "fail"] += 1
                    stats["bytes"] += len(resp.body)
                except (ClientError, CryptoError, ProtocolError, OSError, asyncio.TimeoutError) as exc:
                    rec.update(ok=False, error=repr(exc), t_end=time.time())
                    stats["fail"] += 1
                    await client.reset()
                    if conn is not None:
                        await conn.close()
                        conn = None
                    await asyncio.sleep(0.5)
                cfg.truth.write(rec)
                await asyncio.sleep(rng.uniform(0.0, cfg.profile.gap_max))
    finally:
        if conn is not None:
            await conn.close()
        await client.shutdown()
    return stats


async def run_clients(first: int, count: int, cfg: RunConfig) -> dict[str, int]:
    if not (1 <= first and first + count - 1 <= MAX_CLIENTS and count >= 1):
        raise ClientError(f"client indexes must stay within 1..{MAX_CLIENTS}")
    results = await asyncio.gather(*(client_session(i, cfg) for i in range(first, first + count)),
                                   return_exceptions=True)
    total = {"ok": 0, "fail": 0, "bytes": 0, "crashed": 0}
    for res in results:
        if isinstance(res, BaseException):
            log.error("client crashed: %r", res)
            total["crashed"] += 1
        else:
            for k, v in res.items():
                total[k] += v
    return total


async def once(args: argparse.Namespace, authority_pub: bytes) -> int:
    client = OnionClient(f"{CLIENT_PREFIX}{args.first_index}", authority_pub, directory=args.directory,
                         ca_cert=args.ca_cert, guard_mode=args.guard_mode, guard_file=args.guard_file,
                         https_only=True if args.https_only else None, opsec=args.opsec,
                         uniform_headers=True if args.uniform_headers else None, hops=parse_hops(args.hops))
    await client.bootstrap()
    headers = {"Content-Type": "application/json"} if args.data else None
    body = args.data.encode() if args.data else b""
    try:
        if args.mode == "ordinary":
            resp = await client.fetch(args.url, args.method, body, headers)
        else:
            if not args.onion:
                raise ClientError("--onion required in onion mode")
            conn = await client.connect_onion(args.onion)
            try:
                resp = await conn.request(args.method, args.path, body, headers)
            finally:
                await conn.close()
    finally:
        await client.shutdown()
    for f in client.last_findings:
        print(f"opsec[{f.level}] {f.code}: {f.message}")
    print(f"path={[r.nickname for r in client.last_path]} status={resp.status} bytes={len(resp.body)} "
          f"ttfb={resp.t_first:.3f}s total={resp.t_total:.3f}s")
    print(resp.body[:args.preview].decode("utf-8", "replace"))
    return 0 if resp.status < 400 else 1


def main() -> None:
    ap = argparse.ArgumentParser(description="OnionSim client and traffic generator")
    ap.add_argument("--mode", choices=("ordinary", "onion"), default="ordinary")
    ap.add_argument("--clients", type=int, default=1, help="concurrent clients (1-40)")
    ap.add_argument("--first-index", type=int, default=1, help="first client address 127.0.3.N")
    ap.add_argument("--duration", type=float, default=30.0, help="seconds of burst traffic per client")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--think-mean", type=float, default=2.0, help="mean seconds between bursts")
    ap.add_argument("--scheme", choices=("http", "https"), default="http")
    ap.add_argument("--onion", help="v3 .onion address (onion mode)")
    ap.add_argument("--authority-pub", help="hex Ed25519 key of the directory authority")
    ap.add_argument("--authority-key-file", type=Path, help="authority seed file (pins its public key)")
    ap.add_argument("--directory", type=parse_hostport, default=(DIR_HOST, DIR_PORT), metavar="HOST:PORT")
    ap.add_argument("--ca-cert", type=Path, help="pin the web server certificate (certs/web.crt)")
    ap.add_argument("--truth-out", type=Path, help="write ground-truth JSONL here")
    ap.add_argument("--guard-mode", choices=GUARD_MODES, default="sticky",
                    help="sticky: pin one guard (default); random: new guard per circuit (profiling-prone)")
    ap.add_argument("--guard-file", type=Path, help="persist the pinned guard here across runs")
    ap.add_argument("--hops", default=None, help="circuit length 3-6, or 'random' (guard + N-2 random middles + exit)")
    ap.add_argument("--https-only", action="store_true", help="refuse plain-HTTP URLs (evil-exit defence)")
    ap.add_argument("--opsec", choices=("off", "warn", "block"), default=None,
                    help="inspect requests for credentials/identifiers before they enter a circuit")
    ap.add_argument("--uniform-headers", action="store_true", help="send the same browser-like headers as everyone")
    ap.add_argument("--once", action="store_true", help="single request instead of burst traffic")
    ap.add_argument("--url", default=f"http://{WEB_HOST}:{HTTP_PORT}/", help="--once, ordinary mode")
    ap.add_argument("--path", default="/", help="--once, onion mode")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--data", help="--once: request body (sent as application/json)")
    ap.add_argument("--preview", type=int, default=600, help="--once: body bytes to print")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s [CLIENT] %(message)s")
    try:
        authority_pub = load_authority_pub(args.authority_pub, args.authority_key_file)
        if args.once:
            sys.exit(asyncio.run(once(args, authority_pub)))
        if args.mode == "onion" and not args.onion:
            raise ClientError("--onion required in onion mode")
        truth = TruthLog(args.truth_out)
        cfg = RunConfig(args.mode, authority_pub, args.duration, args.seed,
                        BurstProfile(think_mean=args.think_mean), truth, args.directory, args.scheme,
                        args.onion, args.ca_cert)
        try:
            total = asyncio.run(run_clients(args.first_index, args.clients, cfg))
        finally:
            truth.close()
        print(json.dumps(total))
        sys.exit(0 if total["fail"] == 0 and total["crashed"] == 0 else 2)
    except (ClientError, CryptoError, ProtocolError, OpsecViolation, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
