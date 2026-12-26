"""OnionSim generic relay (R1-R8 on 127.0.1.1-8 : 8001-8008).

Duties: ntor CREATE, EXTEND, onion-layer RELAY forwarding, DESTROY, BEGIN_DIR (proxy to the
HSDir), introduction point (ESTABLISH_INTRO / INTRODUCE1 -> INTRODUCE2), rendezvous point
(ESTABLISH_RENDEZVOUS / RENDEZVOUS1 -> RENDEZVOUS2 cookie circuit join).  A generic relay
refuses BEGIN: only exit relays (exit_relay.py) may open streams to the web server.

Wire conventions used by relay, client and onion service (all payloads <= 498 B):
  CREATE            X(32) | node_id(20)
  CREATED           Y(32) | AUTH(32)
  EXTEND            ip4(4) | port(2) | node_id(20) | X(32)       EXTENDED: Y | AUTH
  BEGIN             b"host:port"                                  END: reason(1)
  ESTABLISH_INTRO   auth_pub(32) | Ed25519 sig(64) over INTRO_SIG_CTX | Df of this hop
  INTRODUCE1        auth_pub(32) | sealed blob                    INTRODUCE2: same bytes
  ESTABLISH_RENDEZVOUS  cookie(20)
  RENDEZVOUS1       cookie(20) | e2e reply(96)                    RENDEZVOUS2: e2e reply(96)
After a rendezvous join the relay splices the two circuits: a cell that no layer here
recognises is re-encrypted with the *other* circuit's backward layer.  The relay never
sees e2e plaintext (AES-256-GCM, keys known only to client and service).

Telemetry: events are POSTed as {"events":[{...}]} to http://127.0.4.1:8080/api/event
(fire-and-forget, dropped silently while the dashboard is down).  No client IP is ever
placed in an event; only relay-to-relay link endpoints, which a real relay also sees.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import dataclasses
import json
import logging
import os
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from enum import IntEnum
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from .cells import (
    MAX_RELAY_DATA,
    PAYLOAD_LEN,
    RELAY_HEADER_LEN,
    Cell,
    CellCmd,
    CellError,
    IsolationError,
    ProtocolError,
    RelayCmd,
    RelayPayload,
    is_lab_address,
    read_cell,
    relay_cell,
    require_lab_address,
    rpc,
)
from .crypto import (
    HandshakeError,
    HopCrypto,
    LayerError,
    originate_backward,
    peel_layer,
    raw_public,
    relay_backward,
    relay_respond,
)
from . import keylog, linkem, topology
from .directory import DIR_HOST, DIR_PORT, RELAY_TTL, RelayDescriptor
from .hsdir import HSDIR_HOST, HSDIR_PORT

log = logging.getLogger("onionsim.relay")

DASH_HOST, DASH_PORT = "127.0.4.1", 8080
TELEMETRY_PATH = "/api/event"
RELAY_TABLE: dict[str, tuple[str, int]] = topology.ALL_RELAYS  # R1-R8 base plan; R9-R60 scale-out (topology.py)
INTRO_SIG_CTX = b"onionsim-establish-intro"
COOKIE_LEN = 20
E2E_REPLY_LEN = 96
MAX_STREAMS_PER_CIRCUIT = 32
CONNECT_TIMEOUT = 5.0
REREGISTER_INTERVAL = max(60, RELAY_TTL // 6)

_EXTEND = struct.Struct(">4sH20s32s")


class EndReason(IntEnum):
    MISC = 1
    REFUSED = 2
    EXITPOLICY = 3
    DONE = 4
    TIMEOUT = 5
    NO_INTRO = 6
    NO_RENDEZVOUS = 7


class DestroyReason(IntEnum):
    PROTOCOL = 1
    TAMPER = 2
    FINISHED = 3
    CHANNEL_CLOSED = 4
    REQUESTED = 5


def pack_extend(address: str, port: int, node_id: bytes, x: bytes) -> bytes:
    return _EXTEND.pack(socket.inet_aton(address), port, node_id, x)


def parse_extend(data: bytes) -> tuple[str, int, bytes, bytes]:
    if len(data) != _EXTEND.size:
        raise CellError("bad EXTEND length")
    ip, port, node_id, x = _EXTEND.unpack(data)
    return socket.inet_ntoa(ip), port, node_id, x


def parse_hostport(text: str, default_host: str = "127.0.0.1") -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep:
        raise argparse.ArgumentTypeError(f"expected HOST:PORT, got {text!r}")
    return host or default_host, int(port)


def load_or_create_keys(key_dir: Optional[Path], nickname: str) -> tuple[Ed25519PrivateKey, X25519PrivateKey]:
    """Persist relay identity (Ed25519) and ntor onion key (X25519) so a restarted relay keeps
    its node_id and can re-register under the same nickname.  key_dir=None -> ephemeral."""
    if key_dir is None:
        return Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
    key_dir.mkdir(parents=True, exist_ok=True)

    def load(name: str, cls: Any) -> Any:
        path = key_dir / f"{nickname}.{name}.key"
        if path.exists():
            return cls.from_private_bytes(bytes.fromhex(path.read_text().strip()))
        key = cls.generate()
        seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(seed.hex())
        return key

    return load("identity", Ed25519PrivateKey), load("onion", X25519PrivateKey)


# --------------------------------------------------------------- telemetry

class Telemetry:
    """Non-blocking event poster for the live dashboard."""

    def __init__(self, node: str, role: str, host: str = DASH_HOST, port: int = DASH_PORT,
                 enabled: bool = True) -> None:
        self.node, self.role, self.host, self.port, self.enabled = node, role, host, port, enabled
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=2048)
        self._warned = False
        self.dropped = 0

    def emit(self, event: str, **fields: Any) -> None:
        if not self.enabled:
            return
        item = {"ts": time.time(), "node": self.node, "role": self.role, "event": event, **fields}
        if self._queue.full():
            with contextlib.suppress(asyncio.QueueEmpty):
                self._queue.get_nowait()
            self.dropped += 1
        self._queue.put_nowait(item)

    async def _post(self, events: list[dict[str, Any]]) -> None:
        body = json.dumps({"events": events}, separators=(",", ":")).encode()
        head = (f"POST {TELEMETRY_PATH} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n").encode()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), 1.0)
        try:
            writer.write(head + body)
            await asyncio.wait_for(writer.drain(), 1.0)
            await asyncio.wait_for(reader.read(256), 1.0)
        finally:
            writer.close()

    async def run(self) -> None:
        if not self.enabled:
            return
        while True:
            batch = [await self._queue.get()]
            while len(batch) < 64 and not self._queue.empty():
                batch.append(self._queue.get_nowait())
            try:
                await self._post(batch)
                self._warned = False
            except (OSError, asyncio.TimeoutError):
                self.dropped += len(batch)
                if not self._warned:
                    log.debug("dashboard %s:%d unreachable; dropping telemetry", self.host, self.port)
                    self._warned = True
                await asyncio.sleep(1.0)


# --------------------------------------------------------------------- spy

def _printable(data: bytes) -> int:
    return sum(1 for b in data if 32 <= b < 127)


def _text(data: bytes, limit: int = 56) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])


class Spy:
    """--spy: show exactly what this relay can and cannot read in each cell."""

    def __init__(self, nickname: str) -> None:
        self.nick = nickname
        self.log = logging.getLogger("onionsim.spy")

    def _emit(self, direction: str, circ_id: int, link: str, raw: bytes, verdict: str,
              readable: int, preview: str) -> None:
        self.log.info(
            "[SPY %s] %s circ=0x%08x link=%s\n  raw512=%s\n  digest=%s\n  readable=%dB "
            "unreadable=%dB of %dB payload; printable-ascii=%dB; preview='%s'",
            self.nick, direction, circ_id, link, raw.hex(), verdict, readable,
            PAYLOAD_LEN - readable, PAYLOAD_LEN, _printable(raw[5:]), preview)

    def forward(self, cell: Cell, link: str, inner: bytes, parsed: Optional[RelayPayload]) -> None:
        if parsed is not None:
            name = RelayCmd(parsed.rel_cmd).name
            self._emit("FWD<-", cell.circ_id, link, cell.pack(),
                       f"MATCH {name} stream={parsed.stream_id} len={len(parsed.data)} "
                       f"(addressed to this relay)",
                       RELAY_HEADER_LEN + len(parsed.data), _text(parsed.data))
        else:
            self._emit("FWD<-", cell.circ_id, link, cell.pack(),
                       "NO-MATCH (inner layers still encrypted; forwarded blindly)",
                       0, _text(inner))

    def backward(self, cell: Cell, link: str) -> None:
        self._emit("BWD<-", cell.circ_id, link, cell.pack(),
                   "n/a (backward layer added; only the client holds the Db keys)", 0,
                   _text(cell.payload))

    def originated(self, cell: Cell, link: str, rel_cmd: int, stream_id: int, data: bytes) -> None:
        self._emit("BWD->", cell.circ_id, link, cell.pack(),
                   f"ORIGINATED {RelayCmd(rel_cmd).name} stream={stream_id} len={len(data)}",
                   RELAY_HEADER_LEN + len(data), _text(data))

    def control(self, direction: str, cell: Cell, link: str, readable: int) -> None:
        self._emit(direction, cell.circ_id, link, cell.pack(),
                   f"n/a ({CellCmd(cell.cmd).name}: cleartext handshake fields)", readable,
                   _text(cell.payload[:readable]))


# ------------------------------------------------------------ link / circuit

class Link:
    """One TCP connection carrying 512-byte cells for many circuits."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer
        peer = writer.get_extra_info("peername") or ("?", 0)
        self.name = f"{peer[0]}:{peer[1]}"
        self.address = peer[0]
        self._lock = asyncio.Lock()

    @property
    def closed(self) -> bool:
        return self.writer.is_closing()

    def write(self, cell: Cell) -> None:
        if self.closed:
            raise ConnectionResetError("link closed")
        self.writer.write(cell.pack())

    async def drain(self) -> None:
        async with self._lock:
            await self.writer.drain()

    def close(self) -> None:
        with contextlib.suppress(OSError, RuntimeError):
            self.writer.close()


class StreamFilter:
    """Pass-through byte filter; exit_relay.py subclasses it for the evil exit."""

    def feed(self, data: bytes) -> bytes:
        return data

    def flush(self) -> bytes:
        return b""


@dataclass(eq=False)
class RelayStream:
    circ: "RelayCircuit"
    sid: int
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    kind: str
    target: str
    up_filter: StreamFilter = field(default_factory=StreamFilter)
    down_filter: StreamFilter = field(default_factory=StreamFilter)
    task: Optional[asyncio.Task[None]] = None
    up_bytes: int = 0
    down_bytes: int = 0
    closed: bool = False


@dataclass(eq=False)
class RelayCircuit:
    in_link: Link
    in_id: int
    crypto: HopCrypto
    out_link: Optional[Link] = None
    out_id: int = 0
    extending: bool = False
    streams: dict[int, RelayStream] = field(default_factory=dict)
    role: str = ""
    intro_key: Optional[bytes] = None
    cookie: Optional[bytes] = None
    joined: Optional["RelayCircuit"] = None
    closed: bool = False


# -------------------------------------------------------------------- relay

class RelayNode:
    role = "relay"

    def __init__(self, nickname: str, host: str, port: int, *,
                 flags: tuple[str, ...] = ("Guard", "Fast", "Stable"), spy: bool = False,
                 telemetry: Optional[Telemetry] = None,
                 directory: tuple[str, int] = (DIR_HOST, DIR_PORT),
                 hsdir: tuple[str, int] = (HSDIR_HOST, HSDIR_PORT),
                 bandwidth: Optional[int] = None, max_circuits: int = 4096,
                 key_dir: Optional[Path] = None) -> None:
        self.nickname = nickname
        self.host = require_lab_address(host)
        self.port = port
        self.directory = (require_lab_address(directory[0]), directory[1])
        self.hsdir = (require_lab_address(hsdir[0]), hsdir[1])
        self.max_circuits = max_circuits
        self._identity, self._onion_priv = load_or_create_keys(key_dir, nickname)
        self.descriptor = RelayDescriptor(
            nickname, host, port, raw_public(self._identity), raw_public(self._onion_priv),
            tuple(sorted(flags)), topology.bandwidth_kbps(nickname) if bandwidth is None else bandwidth, int(time.time()))
        self.node_id = self.descriptor.node_id
        self.spy = Spy(nickname) if spy else None
        self.telemetry = telemetry or Telemetry(nickname, self.role, enabled=False)
        self.registered = asyncio.Event()
        self.stats = {"fwd": 0, "bwd": 0}
        self._by_in: dict[tuple[Link, int], RelayCircuit] = {}
        self._by_out: dict[tuple[Link, int], RelayCircuit] = {}
        self._out_links: dict[tuple[str, int], Link] = {}
        self._link_lock = asyncio.Lock()
        self._intro: dict[bytes, RelayCircuit] = {}
        self._rend: dict[bytes, RelayCircuit] = {}
        self._tasks: set[asyncio.Task[Any]] = set()
        self._server: Optional[asyncio.AbstractServer] = None

    # -- lifecycle ------------------------------------------------------

    def _spawn(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    @property
    def bound_port(self) -> int:
        assert self._server is not None and self._server.sockets
        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._serve_in, self.host, self.port)
        self._spawn(self.telemetry.run())
        self._spawn(self._stats_loop())
        self._spawn(self._register_loop())
        log.info("%s %s listening on %s:%d flags=%s", self.role, self.nickname, self.host,
                 self.port, ",".join(self.descriptor.flags))

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        for task in list(self._tasks):
            task.cancel()
        for circ in list(self._by_in.values()):
            for stream in list(circ.streams.values()):
                self._close_stream(stream)
        for link in list(self._out_links.values()):
            link.close()
        if self._server is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), 1.0)
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _register_loop(self) -> None:
        delay = 0.0
        while True:
            await asyncio.sleep(delay)
            self.descriptor = dataclasses.replace(self.descriptor, published=int(time.time()))
            try:
                resp = await rpc(*self.directory, self.descriptor.sign(self._identity))
            except (OSError, asyncio.TimeoutError, ProtocolError) as exc:
                log.warning("%s: directory unreachable (%s); retrying", self.nickname, exc)
                delay = 2.0
                continue
            if resp.get("ok"):
                self.registered.set()
                delay = REREGISTER_INTERVAL
            else:
                log.error("%s: registration rejected: %s", self.nickname, resp.get("error"))
                delay = 10.0

    async def _stats_loop(self) -> None:
        last = (0, 0)
        while True:
            await asyncio.sleep(1.0)
            cur = (self.stats["fwd"], self.stats["bwd"])
            if cur != last:
                self._ev("stats", fwd=cur[0], bwd=cur[1], circuits=len(self._by_in))
                last = cur

    def _ev(self, event: str, circ: Optional[RelayCircuit] = None, **detail: Any) -> None:
        if circ is not None:
            detail["circ_in"] = circ.in_id
            detail["circ_out"] = circ.out_id
        self.telemetry.emit(event, **detail)

    # -- link handling --------------------------------------------------

    async def _serve_in(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        if peer is None or not is_lab_address(peer[0]):
            writer.close()
            return
        link = Link(reader, linkem.wrap(writer, self.nickname, peer[0]))
        try:
            while (cell := await read_cell(reader)) is not None:
                await self._on_in_cell(link, cell)
        except (CellError, ConnectionError, OSError, asyncio.IncompleteReadError) as exc:
            log.debug("%s: inbound link %s dropped: %s", self.nickname, link.name, exc)
        finally:
            link.close()
            await self._link_down(link)

    async def _on_in_cell(self, link: Link, cell: Cell) -> None:
        try:
            if cell.cmd == CellCmd.CREATE:
                await self._on_create(link, cell)
            elif cell.cmd == CellCmd.RELAY:
                await self._on_relay_fwd(link, cell)
            elif cell.cmd == CellCmd.DESTROY:
                if self.spy:
                    self.spy.control("DESTROY<-", cell, link.name, 1)
                circ = self._by_in.get((link, cell.circ_id))
                if circ is not None:
                    await self._teardown(circ, cell.payload[0] or DestroyReason.REQUESTED,
                                         notify_in=False)
        except (CellError, LayerError, ConnectionError, OSError) as exc:
            log.warning("%s: cell error on %s: %s", self.nickname, link.name, exc)
            circ = self._by_in.get((link, cell.circ_id))
            if circ is not None:
                await self._teardown(circ, DestroyReason.PROTOCOL)

    async def _get_out_link(self, address: str, port: int) -> Link:
        async with self._link_lock:
            link = self._out_links.get((address, port))
            if link is not None and not link.closed:
                return link
            require_lab_address(address)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(address, port, local_addr=(self.host, 0)), CONNECT_TIMEOUT)
            link = Link(reader, linkem.wrap(writer, self.nickname, address))
            self._out_links[(address, port)] = link
            self._spawn(self._serve_out(link, (address, port)))
            return link

    async def _serve_out(self, link: Link, key: tuple[str, int]) -> None:
        try:
            while (cell := await read_cell(link.reader)) is not None:
                circ = self._by_out.get((link, cell.circ_id))
                if circ is None:
                    continue
                try:
                    if cell.cmd == CellCmd.CREATED:
                        await self._on_created(circ, cell)
                    elif cell.cmd == CellCmd.RELAY:
                        await self._on_relay_bwd(circ, cell)
                    elif cell.cmd == CellCmd.DESTROY:
                        await self._teardown(circ, cell.payload[0] or DestroyReason.REQUESTED,
                                             notify_out=False)
                except (CellError, LayerError, ConnectionError, OSError) as exc:
                    log.warning("%s: backward cell error: %s", self.nickname, exc)
                    await self._teardown(circ, DestroyReason.PROTOCOL)
        except (CellError, ConnectionError, OSError, asyncio.IncompleteReadError) as exc:
            log.debug("%s: outbound link %s dropped: %s", self.nickname, link.name, exc)
        finally:
            link.close()
            if self._out_links.get(key) is link:
                del self._out_links[key]
            await self._link_down(link)

    async def _link_down(self, link: Link) -> None:
        for circ in [c for (lk, _), c in self._by_in.items() if lk is link]:
            await self._teardown(circ, DestroyReason.CHANNEL_CLOSED, notify_in=False)
        for circ in [c for (lk, _), c in self._by_out.items() if lk is link]:
            await self._teardown(circ, DestroyReason.CHANNEL_CLOSED, notify_out=False)

    @staticmethod
    def _send_destroy(link: Link, circ_id: int, reason: int) -> None:
        with contextlib.suppress(ConnectionError, OSError):
            link.write(Cell(circ_id, CellCmd.DESTROY, bytes([int(reason) & 0xFF])))

    async def _teardown(self, circ: RelayCircuit, reason: int, *, notify_in: bool = True,
                        notify_out: bool = True) -> None:
        if circ.closed:
            return
        circ.closed = True
        self._by_in.pop((circ.in_link, circ.in_id), None)
        if circ.out_link is not None:
            self._by_out.pop((circ.out_link, circ.out_id), None)
        for stream in list(circ.streams.values()):
            self._close_stream(stream)
        if circ.intro_key is not None and self._intro.get(circ.intro_key) is circ:
            del self._intro[circ.intro_key]
        if circ.cookie is not None and self._rend.get(circ.cookie) is circ:
            del self._rend[circ.cookie]
        if notify_in:
            self._send_destroy(circ.in_link, circ.in_id, reason)
        if notify_out and circ.out_link is not None:
            self._send_destroy(circ.out_link, circ.out_id, reason)
        self._ev("circuit_destroy", circ, reason=int(reason))
        partner, circ.joined = circ.joined, None
        if partner is not None:
            partner.joined = None
            await self._teardown(partner, DestroyReason.FINISHED)

    # -- circuit creation / extension ----------------------------------

    async def _on_create(self, link: Link, cell: Cell) -> None:
        key = (link, cell.circ_id)
        if self.spy:
            self.spy.control("CREATE<-", cell, link.name, 52)
        if (cell.circ_id == 0 or key in self._by_in or len(self._by_in) >= self.max_circuits
                or cell.payload[32:52] != self.node_id):
            self._send_destroy(link, cell.circ_id, DestroyReason.PROTOCOL)
            return
        try:
            reply, keys = relay_respond(self.node_id, self._onion_priv, cell.payload[:32])
        except HandshakeError:
            self._send_destroy(link, cell.circ_id, DestroyReason.PROTOCOL)
            return
        circ = RelayCircuit(link, cell.circ_id, HopCrypto(keys))
        self._by_in[key] = circ
        keylog.write({"ev": "create", "relay": self.nickname, "relay_ip": self.host, "relay_port": self.port,
                      "prev": link.address, "in_id": cell.circ_id, "keys": keylog.keys_dict(keys)})
        created = Cell(cell.circ_id, CellCmd.CREATED, reply)
        link.write(created)
        if self.spy:
            self.spy.control("CREATED->", created, link.name, 64)
        await link.drain()
        self._ev("circuit_create", circ, prev=link.address)

    async def _do_extend(self, circ: RelayCircuit, data: bytes) -> None:
        try:
            address, port, node_id, x = parse_extend(data)
            if (circ.out_link is not None or circ.extending or not is_lab_address(address)
                    or not 1024 <= port <= 65535):
                raise CellError("illegal EXTEND")
        except (CellError, struct.error, OSError):
            await self._teardown(circ, DestroyReason.PROTOCOL)
            return
        circ.extending = True
        try:
            link = await self._get_out_link(address, port)
            while (out_id := secrets.randbelow(0xFFFFFFFF) + 1) and (link, out_id) in self._by_out:
                pass
            if circ.closed:
                return
            circ.out_link, circ.out_id = link, out_id
            self._by_out[(link, out_id)] = circ
            keylog.write({"ev": "extend", "relay": self.nickname, "relay_ip": self.host, "prev": circ.in_link.address,
                          "in_id": circ.in_id, "out_id": out_id, "next": address, "next_port": port})
            create = Cell(out_id, CellCmd.CREATE, x + node_id)
            link.write(create)
            if self.spy:
                self.spy.control("CREATE->", create, link.name, 52)
            await link.drain()
            self._ev("circuit_extend", circ, next=f"{address}:{port}")
        except (OSError, asyncio.TimeoutError, ConnectionError) as exc:
            log.info("%s: EXTEND to %s:%d failed: %s", self.nickname, address, port, exc)
            await self._teardown(circ, DestroyReason.CHANNEL_CLOSED)

    async def _on_created(self, circ: RelayCircuit, cell: Cell) -> None:
        if self.spy:
            self.spy.control("CREATED<-", cell, circ.out_link.name if circ.out_link else "?", 64)
        if not circ.extending:
            return
        circ.extending = False
        await self._back(circ, RelayCmd.EXTENDED, 0, cell.payload[:64])
        self._ev("circuit_extended", circ)

    # -- relay cells ----------------------------------------------------

    async def _on_relay_fwd(self, link: Link, cell: Cell) -> None:
        circ = self._by_in.get((link, cell.circ_id))
        if circ is None:
            return
        inner, parsed = peel_layer(circ.crypto, cell.payload)
        self.stats["fwd"] += 1
        if self.spy:
            self.spy.forward(cell, link.name, inner, parsed)
        if parsed is not None:
            await self._on_recognized(circ, parsed)
        elif circ.out_link is not None:
            circ.out_link.write(relay_cell(circ.out_id, inner))
            await circ.out_link.drain()
        elif circ.joined is not None:
            other = circ.joined
            other.in_link.write(relay_cell(other.in_id, relay_backward(other.crypto, inner)))
            await other.in_link.drain()
        else:
            log.warning("%s: unrecognised cell at last hop (tamper/replay); destroying circuit",
                        self.nickname)
            await self._teardown(circ, DestroyReason.TAMPER)

    async def _on_relay_bwd(self, circ: RelayCircuit, cell: Cell) -> None:
        self.stats["bwd"] += 1
        if self.spy:
            self.spy.backward(cell, circ.out_link.name if circ.out_link else "?")
        circ.in_link.write(relay_cell(circ.in_id, relay_backward(circ.crypto, cell.payload)))
        await circ.in_link.drain()

    def _send_back(self, circ: RelayCircuit, cmd: int, sid: int, data: bytes = b"") -> None:
        if circ.closed:
            return
        cell = relay_cell(circ.in_id, originate_backward(circ.crypto, cmd, sid, data))
        circ.in_link.write(cell)
        self.stats["bwd"] += 1
        if self.spy:
            self.spy.originated(cell, circ.in_link.name, cmd, sid, data)

    async def _back(self, circ: RelayCircuit, cmd: int, sid: int, data: bytes = b"") -> None:
        self._send_back(circ, cmd, sid, data)
        if not circ.closed:
            await circ.in_link.drain()

    async def _end_back(self, circ: RelayCircuit, sid: int, reason: EndReason) -> None:
        await self._back(circ, RelayCmd.END, sid, bytes([int(reason)]))

    async def _send_data(self, circ: RelayCircuit, sid: int, data: bytes) -> None:
        for i in range(0, len(data), MAX_RELAY_DATA):
            if circ.closed:
                return
            await self._back(circ, RelayCmd.DATA, sid, data[i:i + MAX_RELAY_DATA])

    async def _on_recognized(self, circ: RelayCircuit, p: RelayPayload) -> None:
        cmd = RelayCmd(p.rel_cmd)
        if cmd == RelayCmd.DROP:
            return
        if cmd == RelayCmd.EXTEND:
            self._spawn(self._do_extend(circ, p.data))
        elif cmd == RelayCmd.BEGIN:
            await self.on_begin(circ, p)
        elif cmd == RelayCmd.BEGIN_DIR:
            await self._open_stream(circ, p.stream_id, *self.hsdir, kind="dir")
        elif cmd == RelayCmd.DATA:
            await self._stream_data(circ, p)
        elif cmd == RelayCmd.END:
            stream = circ.streams.get(p.stream_id)
            if stream is not None:
                self._close_stream(stream)
        elif cmd == RelayCmd.ESTABLISH_INTRO:
            await self._establish_intro(circ, p.data)
        elif cmd == RelayCmd.INTRODUCE1:
            await self._introduce1(circ, p.data)
        elif cmd == RelayCmd.ESTABLISH_RENDEZVOUS:
            await self._establish_rendezvous(circ, p.data)
        elif cmd == RelayCmd.RENDEZVOUS1:
            await self._rendezvous1(circ, p.data)
        else:
            log.debug("%s: ignoring unexpected %s", self.nickname, cmd.name)

    # -- streams --------------------------------------------------------

    async def on_begin(self, circ: RelayCircuit, p: RelayPayload) -> None:
        """Generic relays never open streams to web servers."""
        log.info("%s: refused BEGIN %r (not an exit)", self.nickname, p.data[:64])
        await self._end_back(circ, p.stream_id, EndReason.EXITPOLICY)
        self._ev("begin_refused", circ)

    def configure_stream(self, stream: RelayStream) -> None:
        """Hook for subclasses to attach byte filters before data flows."""

    async def _open_stream(self, circ: RelayCircuit, sid: int, host: str, port: int, *,
                           kind: str) -> Optional[RelayStream]:
        if sid == 0 or sid in circ.streams or len(circ.streams) >= MAX_STREAMS_PER_CIRCUIT:
            await self._end_back(circ, sid, EndReason.MISC)
            return None
        try:
            require_lab_address(host)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, local_addr=(self.host, 0)), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError, IsolationError) as exc:
            log.info("%s: connect %s:%s failed: %s", self.nickname, host, port, exc)
            await self._end_back(circ, sid, EndReason.REFUSED)
            return None
        writer = linkem.wrap(writer, self.nickname, host)
        if circ.closed or sid in circ.streams:
            writer.close()
            return None
        stream = RelayStream(circ, sid, reader, writer, kind, f"{host}:{port}")
        circ.streams[sid] = stream
        self.configure_stream(stream)
        await self._back(circ, RelayCmd.CONNECTED, sid)
        stream.task = self._spawn(self._pump_down(stream))
        self._ev("stream_open", circ, stream=sid, kind=kind, target=stream.target)
        return stream

    async def _pump_down(self, stream: RelayStream) -> None:
        circ = stream.circ
        try:
            while data := await stream.reader.read(MAX_RELAY_DATA):
                stream.down_bytes += len(data)
                out = stream.down_filter.feed(data)
                if out:
                    await self._send_data(circ, stream.sid, out)
            tail = stream.down_filter.flush()
            if tail:
                await self._send_data(circ, stream.sid, tail)
            if not stream.closed:
                await self._end_back(circ, stream.sid, EndReason.DONE)
        except (ConnectionError, OSError):
            if not stream.closed and not circ.closed:
                with contextlib.suppress(ConnectionError, OSError):
                    await self._end_back(circ, stream.sid, EndReason.MISC)
        finally:
            self._close_stream(stream)

    async def _stream_data(self, circ: RelayCircuit, p: RelayPayload) -> None:
        stream = circ.streams.get(p.stream_id)
        if stream is None:
            return
        stream.up_bytes += len(p.data)
        out = stream.up_filter.feed(p.data)
        if not out:
            return
        try:
            stream.writer.write(out)
            await stream.writer.drain()
        except (ConnectionError, OSError):
            await self._end_back(circ, stream.sid, EndReason.MISC)
            self._close_stream(stream)

    def _close_stream(self, stream: RelayStream) -> None:
        if stream.closed:
            return
        stream.closed = True
        stream.circ.streams.pop(stream.sid, None)
        with contextlib.suppress(OSError, RuntimeError):
            stream.writer.close()
        if stream.task is not None and stream.task is not asyncio.current_task():
            stream.task.cancel()
        self._ev("stream_close", stream.circ, stream=stream.sid, up=stream.up_bytes,
                 down=stream.down_bytes)

    # -- onion-service roles -------------------------------------------

    async def _establish_intro(self, circ: RelayCircuit, data: bytes) -> None:
        if len(data) != 96 or circ.role:
            await self._teardown(circ, DestroyReason.PROTOCOL)
            return
        pub, sig = data[:32], data[32:]
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(
                sig, INTRO_SIG_CTX + circ.crypto.keys.df)
        except (InvalidSignature, ValueError):
            await self._teardown(circ, DestroyReason.PROTOCOL)
            return
        circ.role, circ.intro_key = "intro", pub
        self._intro[pub] = circ
        await self._back(circ, RelayCmd.INTRO_ESTABLISHED, 0)
        self._ev("intro_established", circ)

    async def _introduce1(self, circ: RelayCircuit, data: bytes) -> None:
        target = self._intro.get(data[:32]) if len(data) > 32 else None
        if target is None or target.closed:
            await self._end_back(circ, 0, EndReason.NO_INTRO)
            return
        await self._back(target, RelayCmd.INTRODUCE2, 0, data)
        self._ev("introduce_relayed", target)

    async def _establish_rendezvous(self, circ: RelayCircuit, cookie: bytes) -> None:
        if len(cookie) != COOKIE_LEN or circ.role or cookie in self._rend or len(self._rend) >= 4096:
            await self._end_back(circ, 0, EndReason.MISC)
            return
        circ.role, circ.cookie = "rend", cookie
        self._rend[cookie] = circ
        await self._back(circ, RelayCmd.RENDEZVOUS_ESTABLISHED, 0)
        self._ev("rendezvous_established", circ)

    async def _rendezvous1(self, circ: RelayCircuit, data: bytes) -> None:
        if len(data) != COOKIE_LEN + E2E_REPLY_LEN:
            await self._teardown(circ, DestroyReason.PROTOCOL)
            return
        cookie, reply = data[:COOKIE_LEN], data[COOKIE_LEN:]
        client = self._rend.get(cookie)
        if (client is None or client.closed or client.joined is not None or circ.joined is not None
                or circ.role == "rend"):
            await self._end_back(circ, 0, EndReason.NO_RENDEZVOUS)
            return
        del self._rend[cookie]
        client.cookie = None
        client.joined, circ.joined, circ.role = circ, client, "rend"
        await self._back(client, RelayCmd.RENDEZVOUS2, 0, reply)
        self._ev("rendezvous_joined", client, other_in=circ.in_id)


# ---------------------------------------------------------------------- CLI

def add_common_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--host", help="override listen address")
    ap.add_argument("--port", type=int, help="override listen port")
    ap.add_argument("--nickname", help="override nickname")
    ap.add_argument("--directory", type=lambda s: parse_hostport(s), default=(DIR_HOST, DIR_PORT),
                    metavar="HOST:PORT")
    ap.add_argument("--dashboard", type=lambda s: parse_hostport(s), default=(DASH_HOST, DASH_PORT),
                    metavar="HOST:PORT")
    ap.add_argument("--no-telemetry", action="store_true", help="do not post events to the dashboard")
    ap.add_argument("--key-dir", type=Path, default=Path("relay_keys"),
                    help="persist relay keys here so restarts keep the same identity")
    ap.add_argument("--ephemeral", action="store_true", help="generate fresh keys (no persistence)")
    ap.add_argument("--spy", action="store_true",
                    help="log raw 512B cells, digest match status and readable/unreadable bytes")
    ap.add_argument("-v", "--verbose", action="store_true")


def configure_logging(tag: str, verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format=f"%(asctime)s [{tag}] %(message)s")


async def serve_node(node: RelayNode) -> None:
    await node.start()
    try:
        await asyncio.Event().wait()
    finally:
        await node.stop()


def main() -> None:
    ap = argparse.ArgumentParser(description="OnionSim generic relay")
    ap.add_argument("--id", choices=sorted(RELAY_TABLE), required=True, help="R1..R8 (R9..R60 with --relays in run_all)")
    add_common_args(ap)
    args = ap.parse_args()
    host, port = RELAY_TABLE[args.id]
    nickname = args.nickname or args.id
    configure_logging(nickname, args.verbose)
    node = RelayNode(nickname, args.host or host, args.port or port, spy=args.spy,
                     telemetry=Telemetry(nickname, "relay", *args.dashboard,
                                         enabled=not args.no_telemetry),
                     directory=args.directory, key_dir=None if args.ephemeral else args.key_dir)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(serve_node(node))


if __name__ == "__main__":
    main()
