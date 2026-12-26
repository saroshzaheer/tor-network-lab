"""OnionSim onion service (127.0.2.2:9002): "Anonymous Whistleblower Drop Box".

Lifecycle
  1. Identity: Ed25519 key -> v3 .onion address (persist with --key-file for a stable address).
  2. Three introduction circuits (Guard -> Middle -> IP), each with its own auth key and an
     ESTABLISH_INTRO signed over the IP hop's digest key.
  3. Descriptor (intro points + X25519 enc key) encrypted, Ed25519-signed and PUBLISHed to the
     HSDir through a 3-hop BEGIN_DIR circuit (current and next time period).
  4. INTRODUCE2 -> open the sealed blob -> build a 4-hop circuit (3 relays disjoint from the
     client's G and M, then the client's RP) -> e2e handshake -> RENDEZVOUS1.
  5. HTTP is served over AES-256-GCM e2e cells (E2ESession); relays and the RP see only
     ciphertext.  The same HTTP handler also listens on 127.0.2.2:9002 as the local backend.

Privacy: the service never learns a client address (clients reach it through circuits) and
never logs circuit ids, peers or timestamps finer than one hour.  Submissions live in memory
only; the receipt token is stored as its SHA-256.

API (JSON)
  GET  /api/v1/info                      service description
  POST /api/v1/submit                    {"title"?, "message"} -> 201 {"receipt", "status"}
  GET  /api/v1/receipt/<receipt>         status and journalist reply
  GET  /api/v1/admin/inbox               Authorization: Bearer <admin token>
  GET  /api/v1/admin/submission/<id>     full submission (admin)
  POST /api/v1/admin/reply/<id>          {"reply"} (admin)
  GET  /blob/<kb>   GET /health          test traffic and liveness
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import heapq
import os
import hmac
import json
import logging
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import pow as powmod
from .cells import ProtocolError, RelayCmd, require_lab_address
from .client import (
    BUILD_TIMEOUT,
    CircuitError,
    ClientCircuit,
    ClientError,
    E2EState,
    E2EStream,
    OnionClient,
    RelayInfo,
    dir_request,
    e2e_digest_keys,
    load_authority_pub,
    open_introduce,
    parse_introduce,
)
from .crypto import (
    CryptoError,
    e2e_service_respond,
    onion_address,
    raw_public,
    sign_descriptor,
    time_period,
)
from .directory import DIR_HOST, DIR_PORT, load_or_create_key
from .relay import (
    DASH_HOST,
    DASH_PORT,
    INTRO_SIG_CTX,
    Telemetry,
    parse_hostport,
)
from .webserver import (
    HttpError,
    HttpRequest,
    RequestParser,
    blob_response,
    build_response,
    error_response,
)

log = logging.getLogger("onionsim.service")

SERVICE_HOST, SERVICE_PORT = "127.0.2.2", 9002
INTRO_POINTS = 3
REPUBLISH_SECONDS = 1800
MAINTAIN_SECONDS = 5.0
IDLE_TIMEOUT = 300.0
MAX_TITLE, MAX_MESSAGE, MAX_SUBMISSIONS, MAX_REPLY = 200, 64 * 1024, 1000, 16 * 1024


# --------------------------------------------------------------------- app

@dataclass(slots=True)
class Submission:
    sid: str
    title: str
    message: str
    received_hour: int
    receipt_hash: str
    reply: Optional[str] = None


def _json(status: int, obj: Any, keep_alive: bool = True) -> bytes:
    return build_response(status, json.dumps(obj, separators=(",", ":")).encode(),
                          "application/json", keep_alive=keep_alive)


class DropBoxApp:
    """Transport-independent HTTP handler for the drop box."""

    def __init__(self, admin_token: str) -> None:
        self._token = admin_token.encode()
        self._subs: dict[str, Submission] = {}
        self._by_receipt: dict[str, str] = {}

    def _is_admin(self, req: HttpRequest) -> bool:
        auth = req.headers.get("authorization", "")
        return auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].encode(), self._token)

    @staticmethod
    def _body(req: HttpRequest) -> dict[str, Any]:
        try:
            obj = json.loads(req.body or b"{}")
        except ValueError:
            raise HttpError(400, "body must be JSON") from None
        if not isinstance(obj, dict):
            raise HttpError(400, "body must be a JSON object")
        return obj

    def handle(self, req: HttpRequest) -> bytes:
        try:
            return self._route(req)
        except HttpError as err:
            return _json(err.status, {"error": str(err)}, keep_alive=not req.wants_close)

    def _route(self, req: HttpRequest) -> bytes:
        ka, path, method = not req.wants_close, req.path, req.method
        if method in ("GET", "HEAD"):
            if (blob := blob_response(path, ka, method == "HEAD")) is not None:
                return blob
            if path == "/":
                page = (b"<!doctype html><meta charset=utf-8><title>Drop Box</title><body style=\""
                        b"font-family:sans-serif;max-width:40em;margin:3em auto\"><h1>Anonymous "
                        b"Whistleblower Drop Box</h1><p>POST JSON {\"message\": ...} to "
                        b"/api/v1/submit. Keep the receipt you get back.</p></body>")
                return build_response(200, page, keep_alive=ka)
            if path == "/health":
                return build_response(200, b"ok\n", "text/plain", keep_alive=ka)
            if path == "/api/v1/info":
                return _json(200, {"service": "Anonymous Whistleblower Drop Box", "version": 1,
                                   "max_message_bytes": MAX_MESSAGE, "logs_client_addresses": False}, ka)
            if path.startswith("/api/v1/receipt/"):
                return self._receipt(path.rsplit("/", 1)[1], ka)
            if path == "/api/v1/admin/inbox":
                self._require_admin(req)
                return _json(200, {"submissions": [
                    {"id": s.sid, "title": s.title, "received_hour": s.received_hour,
                     "bytes": len(s.message), "replied": s.reply is not None}
                    for s in self._subs.values()]}, ka)
            if path.startswith("/api/v1/admin/submission/"):
                self._require_admin(req)
                sub = self._subs.get(path.rsplit("/", 1)[1])
                if sub is None:
                    raise HttpError(404, "no such submission")
                return _json(200, {"id": sub.sid, "title": sub.title, "message": sub.message,
                                   "received_hour": sub.received_hour, "reply": sub.reply}, ka)
            raise HttpError(404, "not found")
        if method == "POST":
            if path == "/api/v1/submit":
                return self._submit(self._body(req), ka)
            if path.startswith("/api/v1/admin/reply/"):
                self._require_admin(req)
                sub = self._subs.get(path.rsplit("/", 1)[1])
                if sub is None:
                    raise HttpError(404, "no such submission")
                reply = self._body(req).get("reply")
                if not isinstance(reply, str) or not 0 < len(reply) <= MAX_REPLY:
                    raise HttpError(400, "reply must be a non-empty string")
                sub.reply = reply
                return _json(200, {"ok": True}, ka)
            raise HttpError(404, "not found")
        raise HttpError(405, "method not allowed")

    def _require_admin(self, req: HttpRequest) -> None:
        if not self._is_admin(req):
            raise HttpError(401, "admin token required")

    def _submit(self, obj: dict[str, Any], ka: bool) -> bytes:
        message, title = obj.get("message"), obj.get("title", "")
        if not isinstance(message, str) or not 0 < len(message.encode()) <= MAX_MESSAGE:
            raise HttpError(400, f"message must be 1..{MAX_MESSAGE} bytes")
        if not isinstance(title, str) or len(title) > MAX_TITLE:
            raise HttpError(400, f"title must be a string of at most {MAX_TITLE} characters")
        if len(self._subs) >= MAX_SUBMISSIONS:
            raise HttpError(507, "drop box is full")
        receipt, sid = secrets.token_hex(16), secrets.token_hex(4)
        rhash = hashlib.sha256(receipt.encode()).hexdigest()
        self._subs[sid] = Submission(sid, title, message, int(time.time() // 3600 * 3600), rhash)
        self._by_receipt[rhash] = sid
        return _json(201, {"receipt": receipt, "status": "received"}, ka)

    def _receipt(self, receipt: str, ka: bool) -> bytes:
        sid = self._by_receipt.get(hashlib.sha256(receipt.encode()).hexdigest())
        sub = self._subs.get(sid or "")
        if sub is None:
            raise HttpError(404, "unknown receipt")
        return _json(200, {"status": "replied" if sub.reply else "received",
                           "received_hour": sub.received_hour, "reply": sub.reply}, ka)


# ------------------------------------------------------------------ service

@dataclass(eq=False)
class IntroPoint:
    relay: RelayInfo
    auth: Ed25519PrivateKey
    circ: ClientCircuit
    task: Optional["asyncio.Task[None]"] = None

    @property
    def auth_pub(self) -> bytes:
        return raw_public(self.auth)


@dataclass(eq=False)
class ServiceState:
    intro: list[IntroPoint] = field(default_factory=list)
    last_publish: float = 0.0


# Introduction handling is the scarce resource: each INTRODUCE2 costs a 4-hop rendezvous circuit.  Like Tor
# (proposal 327), requests wait in a queue ordered by verified proof-of-work effort and the lowest are shed.
MAX_WORKERS = 16
INTRO_MAX_AGE = 15.0     # a client gives up after ~15 s, so older requests are not worth serving


@dataclass
class PowConfig:
    effort: int = 0          # suggested effort in the descriptor; 0 = PoW off (FIFO, nothing verified)
    workers: int = 4         # concurrent rendezvous builds
    queue: int = 48          # pending introductions kept
    adaptive: bool = True    # raise the suggested effort under pressure, lower it when calm (Tor prop 327)
    max_effort: int = 22
    epoch: str = ""          # changing it resets the controller (new seed, effort back to the base)

    @classmethod
    def load(cls, path: Optional[Path]) -> "PowConfig":
        cfg = cls()
        if path is None or not path.is_file():
            return cfg
        try:
            raw = json.loads(path.read_text())
            cfg.effort = max(0, min(int(raw.get("effort", 0)), 22))
            cfg.workers = max(1, min(int(raw.get("workers", 4)), MAX_WORKERS))
            cfg.queue = max(1, min(int(raw.get("queue", 48)), 4096))
            cfg.adaptive = bool(raw.get("adaptive", True))
            cfg.max_effort = max(cfg.effort, min(int(raw.get("max_effort", 22)), 22))
            cfg.epoch = str(raw.get("epoch", ""))[:40]
        except (OSError, ValueError, TypeError, AttributeError):
            log.warning("ignoring malformed PoW config %s", path)
        return cfg


@dataclass
class IntroStats:
    received: int = 0
    served: int = 0
    served_pow: int = 0
    dropped: int = 0
    dropped_worthy: int = 0  # shed although it carried at least the suggested effort
    expired: int = 0
    failed: int = 0
    invalid_pow: int = 0
    bad_auth: int = 0
    wait_ms: list[float] = field(default_factory=list)


class OnionService:
    def __init__(self, authority_pub: bytes, identity: Ed25519PrivateKey, *, host: str = SERVICE_HOST,
                 port: int = SERVICE_PORT, directory: tuple[str, int] = (DIR_HOST, DIR_PORT),
                 admin_token: Optional[str] = None, n_intro: int = INTRO_POINTS,
                 telemetry: Optional[Telemetry] = None, pow_file: Optional[Path] = None,
                 stats_file: Optional[Path] = None) -> None:
        self.host, self.port = require_lab_address(host), port
        self.identity = identity
        self.address = onion_address(raw_public(identity))
        self.admin_token = admin_token or secrets.token_urlsafe(24)
        self.app = DropBoxApp(self.admin_token)
        self.n_intro = n_intro
        self.net = OnionClient(host, authority_pub, directory=directory)
        self.telemetry = telemetry or Telemetry("OnionSvc", "service", enabled=False)
        self.ready = asyncio.Event()
        self._enc_priv = X25519PrivateKey.generate()
        self._state = ServiceState()
        self.pow_file, self.stats_file = pow_file, stats_file
        self.pow = PowConfig.load(pow_file)
        self.effort_now = self.pow.effort          # suggested effort currently published
        self._pressure_s = self._calm_s = 0
        self._last_dropped = 0
        self._pow_seed = secrets.token_bytes(16)
        self._queue: list[tuple[int, float, int, IntroPoint, bytes]] = []
        self._seq = 0
        self._qready = asyncio.Event()
        self._busy = 0
        self.stats = IntroStats()
        self._tasks: set[asyncio.Task[Any]] = set()
        self._server: Optional[asyncio.AbstractServer] = None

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
        await self.net.bootstrap()
        self._server = await asyncio.start_server(self._local_client, self.host, self.port)
        self._spawn(self.telemetry.run())
        self._spawn(self._maintain())
        self._spawn(self._config_loop())
        for i in range(MAX_WORKERS):
            self._spawn(self._worker(i))
        log.info("onion service %s (local backend %s:%d)", self.address, self.host, self.bound_port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for ip in self._state.intro:
            await ip.circ.close()
        await self.net.shutdown()

    # -- introduction points / descriptor ---------------------------------

    async def _add_intro_point(self) -> None:
        assert self.net.guard is not None
        used = [ip.relay for ip in self._state.intro]
        (relay,) = self.net.pick_relays(self.net.non_exits(), 1, [self.net.guard, *used])
        (middle,) = self.net.pick_relays(self.net.non_exits(), 1, [self.net.guard, relay])
        circ = await ClientCircuit(self.host, "intro").build([self.net.guard, middle, relay])
        try:
            auth = Ed25519PrivateKey.generate()
            sig = auth.sign(INTRO_SIG_CTX + circ.hops[-1].keys.df)
            await circ.send_relay(RelayCmd.ESTABLISH_INTRO, 0, raw_public(auth) + sig)
            await circ.wait_ctrl({RelayCmd.INTRO_ESTABLISHED}, BUILD_TIMEOUT)
        except BaseException:
            await circ.close()
            raise
        ip = IntroPoint(relay, auth, circ)
        ip.task = self._spawn(self._intro_loop(ip))
        self._state.intro.append(ip)
        self.telemetry.emit("intro_point_ready", relay=relay.nickname)

    async def _intro_loop(self, ip: IntroPoint) -> None:
        while not ip.circ.closed:
            try:
                _, p = await ip.circ.wait_ctrl({RelayCmd.INTRODUCE2}, 60.0)
            except CircuitError:
                continue
            self._enqueue(ip, p.data)

    # -- introduction queue (anti-DoS) ----------------------------------------

    def _enqueue(self, ip: IntroPoint, data: bytes) -> None:
        st = self.stats
        st.received += 1
        if len(data) <= 32 or data[:32] != ip.auth_pub:
            st.bad_auth += 1
            return
        effort, sealed, invalid = (powmod.effort_of(self._pow_seed, data[32:]) if self.pow.effort > 0
                                   else (0, powmod.split(data[32:])[2], False))
        st.invalid_pow += invalid
        self._seq += 1
        heapq.heappush(self._queue, (-effort, time.monotonic(), self._seq, ip, data[:32] + sealed))
        while len(self._queue) > self.pow.queue:      # shed the lowest effort, newest first among equals
            worst = max(self._queue, key=lambda e: (e[0], e[1]))
            self._queue.remove(worst)
            heapq.heapify(self._queue)
            st.dropped += 1
            st.dropped_worthy += self.effort_now > 0 and -worst[0] >= self.effort_now
        self._qready.set()

    async def _worker(self, idx: int) -> None:
        while True:
            if idx >= self.pow.workers:
                await asyncio.sleep(0.5)
                continue
            if not self._queue:
                self._qready.clear()
                await self._qready.wait()
                continue
            neg_effort, t_in, _, ip, data = heapq.heappop(self._queue)
            wait = time.monotonic() - t_in
            if wait > INTRO_MAX_AGE:
                self.stats.expired += 1
                self.stats.dropped_worthy += self.effort_now > 0 and -neg_effort >= self.effort_now
                continue
            self.stats.wait_ms = (self.stats.wait_ms + [round(wait * 1000, 1)])[-200:]
            self._busy += 1
            try:
                if await self._handle_introduce(ip, data):
                    self.stats.served += 1
                    self.stats.served_pow += neg_effort < 0
                else:
                    self.stats.failed += 1
            finally:
                self._busy -= 1

    def _adapt(self) -> bool:
        """One-second step of the effort controller; returns True when the suggested effort changed."""
        if self.pow.effort == 0 or not self.pow.adaptive:
            return False
        # Only requests that paid at least the suggested effort count: a queue full of free spam is already
        # handled by the priority order, raising the price would only hurt honest users.
        drops = self.stats.dropped_worthy - self._last_dropped
        self._last_dropped = self.stats.dropped_worthy
        worthy = sum(1 for e in self._queue if -e[0] >= self.effort_now)
        pressured = drops > 0 or worthy >= max(2, 2 * self.pow.workers)
        calm = worthy == 0 and drops == 0
        self._pressure_s = self._pressure_s + 1 if pressured else 0
        self._calm_s = self._calm_s + 1 if calm else 0
        if self._pressure_s >= 3 and self.effort_now < self.pow.max_effort:
            self.effort_now += 1
            self._pressure_s = 0
            return True
        if self._calm_s >= 10 and self.effort_now > self.pow.effort:
            self.effort_now -= 1
            self._calm_s = 0
            return True
        return False

    async def _config_loop(self) -> None:
        while True:
            await asyncio.sleep(1.0)
            new = PowConfig.load(self.pow_file)
            republish = False
            if new.effort != self.pow.effort or new.epoch != self.pow.epoch:
                self._pow_seed = secrets.token_bytes(16)
                self.effort_now = new.effort
                self._last_dropped = self.stats.dropped_worthy
                self._pressure_s = self._calm_s = 0
                republish = True
                log.info("PoW base effort set to %d", new.effort)
            self.pow = new
            if self._adapt():
                republish = True
                log.info("PoW suggested effort adapted to %d", self.effort_now)
            if republish:
                self._spawn(self._republish())
            self._qready.set()
            self._write_stats()

    async def _republish(self) -> None:
        with contextlib.suppress(ClientError, CryptoError, ProtocolError, OSError, asyncio.TimeoutError):
            await self._publish()

    def _write_stats(self) -> None:
        if self.stats_file is None:
            return
        st = self.stats
        w = sorted(st.wait_ms)
        doc = {"t": time.time(), "effort": self.pow.effort, "effort_now": self.effort_now, "adaptive": self.pow.adaptive,
               "epoch": self.pow.epoch, "dropped_worthy": st.dropped_worthy, "workers": self.pow.workers, "queue_max": self.pow.queue,
               "queue_len": len(self._queue), "busy": self._busy, "received": st.received, "served": st.served,
               "served_pow": st.served_pow, "dropped": st.dropped, "expired": st.expired, "failed": st.failed,
               "invalid_pow": st.invalid_pow, "bad_auth": st.bad_auth,
               "wait_ms_p50": w[len(w) // 2] if w else None, "wait_ms_p90": w[int(len(w) * .9)] if w else None,
               "descriptor_revision": int(self._state.last_publish)}
        tmp = self.stats_file.with_suffix(".tmp")
        with contextlib.suppress(OSError):
            tmp.write_text(json.dumps(doc))
            os.replace(tmp, self.stats_file)

    async def _publish(self) -> None:
        body = {"enc_key": raw_public(self._enc_priv).hex(),
                "intro_points": [{"nickname": ip.relay.nickname, "node_id": ip.relay.node_id.hex(),
                                  "address": ip.relay.address, "port": ip.relay.port,
                                  "onion_key": ip.relay.onion_key.hex(), "auth_key": ip.auth_pub.hex()}
                                 for ip in self._state.intro]}
        if self.effort_now > 0:
            body["pow"] = {"type": "hashcash-sha256-v1", "seed": self._pow_seed.hex(), "effort": self.effort_now}
        base = time_period()
        for period in (base, base + 1):
            env = sign_descriptor(self.identity, body, period, revision=int(time.time()))
            circ = await self.net.hsdir_circuit()
            try:
                resp = await dir_request(circ, {"op": "PUBLISH", "descriptor": env})
            finally:
                await circ.close()
            if not resp.get("ok"):
                raise ClientError(f"HSDir rejected descriptor: {resp.get('error')}")
        self._state.last_publish = time.monotonic()
        self.ready.set()
        self.telemetry.emit("descriptor_published", intro_points=len(self._state.intro))
        log.info("descriptor published (%d introduction points)", len(self._state.intro))

    async def _maintain(self) -> None:
        while True:
            try:
                alive = [ip for ip in self._state.intro if not ip.circ.closed]
                changed = len(alive) != len(self._state.intro)
                self._state.intro = alive
                while len(self._state.intro) < self.n_intro:
                    await self._add_intro_point()
                    changed = True
                if changed or time.monotonic() - self._state.last_publish > REPUBLISH_SECONDS:
                    await self._publish()
            except (ClientError, CryptoError, ProtocolError, OSError, asyncio.TimeoutError) as exc:
                log.warning("maintenance failed (%s); retrying", exc)
            await asyncio.sleep(MAINTAIN_SECONDS)

    # -- rendezvous ---------------------------------------------------------

    async def _handle_introduce(self, ip: IntroPoint, data: bytes) -> bool:
        circ: Optional[ClientCircuit] = None
        try:
            if data[:32] != ip.auth_pub:
                return False
            plain = parse_introduce(open_introduce(self._enc_priv, data[32:]))
            require_lab_address(plain.rp_address)
            rp = RelayInfo("RP", plain.rp_node_id, plain.rp_address, plain.rp_port, plain.rp_onion_key)
            avoid = [r for r in self.net.relays if r.node_id in plain.avoid]
            guard = self.net.guard
            assert guard is not None
            if guard.node_id in {r.node_id for r in avoid} | {rp.node_id}:
                (guard,) = self.net.pick_relays(self.net.non_exits(), 1, [rp, *avoid])
            rest = self.net.pick_relays(self.net.non_exits(), 2, [rp, guard, *avoid])
            circ = await ClientCircuit(self.host, "rendezvous").build([guard, *rest, rp])
            reply, session = e2e_service_respond(self.identity, plain.client_x)
            c2s, s2c = e2e_digest_keys(plain.cookie, plain.client_x, reply[:32])
            circ.e2e = E2EState(session, send_key=s2c, recv_key=c2s)
            await circ.send_relay(RelayCmd.RENDEZVOUS1, 0, plain.cookie + reply)
            self.telemetry.emit("rendezvous_joined")
            self._spawn(self._serve_then_close(circ))
            circ = None
            return True
        except (ClientError, CryptoError, ProtocolError, OSError, asyncio.TimeoutError) as exc:
            log.info("introduction handling failed: %s", exc)
            return False
        finally:
            if circ is not None:
                await circ.close()

    async def _serve_then_close(self, circ: ClientCircuit) -> None:
        try:
            await self._serve_stream(E2EStream(circ), circ)
        finally:
            await circ.close()

    async def _serve_stream(self, stream: E2EStream, circ: ClientCircuit) -> None:
        parser = RequestParser()
        try:
            while not circ.closed:
                data = await asyncio.wait_for(stream.read(), IDLE_TIMEOUT)
                if not data:
                    return
                try:
                    requests = parser.feed(data)
                except HttpError as err:
                    await stream.write(error_response(err))
                    return
                for req in requests:
                    await stream.write(self.app.handle(req))
                    if req.wants_close:
                        return
        except (CircuitError, asyncio.TimeoutError):
            return
        finally:
            await stream.close()

    # -- local backend (127.0.2.2:9002) ---------------------------------------

    async def _local_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        parser = RequestParser()
        try:
            while data := await asyncio.wait_for(reader.read(65536), IDLE_TIMEOUT):
                try:
                    requests = parser.feed(data)
                except HttpError as err:
                    writer.write(error_response(err))
                    await writer.drain()
                    return
                for req in requests:
                    writer.write(self.app.handle(req))
                    await writer.drain()
                    if req.wants_close:
                        return
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


async def _amain(args: argparse.Namespace) -> None:
    authority_pub = load_authority_pub(args.authority_pub, args.authority_key_file)
    identity = load_or_create_key(args.key_file)
    service = OnionService(authority_pub, identity, host=args.host, port=args.port,
                           directory=args.directory, admin_token=args.admin_token,
                           telemetry=Telemetry("OnionSvc", "service", *args.dashboard,
                                               enabled=not args.no_telemetry),
                           pow_file=args.pow_file, stats_file=args.stats_file)
    await service.start()
    args.address_file.write_text(service.address + "\n")
    print(f"onion_address={service.address}", flush=True)
    if args.admin_token is None:
        print(f"admin_token={service.admin_token}", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        await service.stop()


def main() -> None:
    ap = argparse.ArgumentParser(description="OnionSim onion service (whistleblower drop box)")
    ap.add_argument("--host", default=SERVICE_HOST)
    ap.add_argument("--port", type=int, default=SERVICE_PORT)
    ap.add_argument("--authority-pub", help="hex Ed25519 key of the directory authority")
    ap.add_argument("--authority-key-file", type=Path)
    ap.add_argument("--directory", type=parse_hostport, default=(DIR_HOST, DIR_PORT), metavar="HOST:PORT")
    ap.add_argument("--key-file", type=Path, help="persist the service identity seed (stable .onion)")
    ap.add_argument("--address-file", type=Path, default=Path("onion_address.txt"))
    ap.add_argument("--admin-token", help="journalist token (random and printed once if omitted)")
    ap.add_argument("--dashboard", type=parse_hostport, default=(DASH_HOST, DASH_PORT), metavar="HOST:PORT")
    ap.add_argument("--pow-file", type=Path, help="JSON {effort, workers, queue}; re-read every second")
    ap.add_argument("--stats-file", type=Path, help="write introduction-queue statistics here every second")
    ap.add_argument("--no-telemetry", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s [ONION] %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_amain(args))


if __name__ == "__main__":
    main()
