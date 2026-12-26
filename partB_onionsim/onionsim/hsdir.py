"""HSDir descriptor store (127.0.0.11:7001).

Relays proxy a BEGIN_DIR stream to this server; the stream carries 4-byte
length-prefixed JSON requests:
  {"op":"PUBLISH","descriptor":{envelope}} -> {"ok":true,"key":hex}
  {"op":"GET","key":hex}                   -> {"ok":true,"descriptor":{envelope}}
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import time
from typing import Any, Optional

from .cells import (
    ProtocolError,
    is_lab_address,
    read_msg,
    require_lab_address,
    write_msg,
)
from .crypto import (
    TIME_PERIOD_SECONDS,
    DescriptorError,
    canonical_json,
    hsdir_lookup_key,
    time_period,
    verify_descriptor,
)

log = logging.getLogger("onionsim.hsdir")

HSDIR_HOST, HSDIR_PORT = "127.0.0.11", 7001
MAX_DESCRIPTOR_BYTES = 16384
MAX_ENTRIES = 4096
DESCRIPTOR_TTL = 2 * TIME_PERIOD_SECONDS


class PublishError(ValueError):
    """Descriptor rejected by the HSDir."""


class HSDirStore:
    def __init__(self, host: str = HSDIR_HOST, port: int = HSDIR_PORT,
                 max_entries: int = MAX_ENTRIES, ttl: int = DESCRIPTOR_TTL) -> None:
        self.host = require_lab_address(host)
        self.port = port
        self.max_entries = max_entries
        self.ttl = ttl
        self._store: dict[str, tuple[dict[str, Any], float]] = {}
        self._server: Optional[asyncio.AbstractServer] = None

    @property
    def bound_port(self) -> int:
        assert self._server is not None and self._server.sockets
        return self._server.sockets[0].getsockname()[1]

    def _expire(self, now: float) -> None:
        for key in [k for k, (_, exp) in self._store.items() if exp <= now]:
            del self._store[key]

    def publish(self, env: dict[str, Any], now: Optional[float] = None) -> dict[str, Any]:
        t = time.time() if now is None else now
        try:
            if len(canonical_json(env)) > MAX_DESCRIPTOR_BYTES:
                raise PublishError("descriptor too large")
            pub = verify_descriptor(env)
        except (DescriptorError, TypeError) as exc:
            raise PublishError(f"invalid descriptor: {exc}") from exc
        period = env["period"]
        if abs(period - time_period(t)) > 1:
            raise PublishError("time period out of range")
        key = hsdir_lookup_key(pub, period).hex()
        self._expire(t)
        old = self._store.get(key)
        if old is not None and old[0]["revision"] >= env["revision"]:
            raise PublishError("stale revision")
        if old is None and len(self._store) >= self.max_entries:
            raise PublishError("store full")
        self._store[key] = (env, t + self.ttl)
        log.info("published %s... period=%d rev=%d", key[:12], period, env["revision"])
        return {"ok": True, "key": key}

    def get(self, key: Any, now: Optional[float] = None) -> dict[str, Any]:
        t = time.time() if now is None else now
        if not isinstance(key, str) or len(key) != 64:
            return {"ok": False, "error": "bad key"}
        self._expire(t)
        entry = self._store.get(key.lower())
        if entry is None:
            return {"ok": False, "error": "NOT_FOUND"}
        return {"ok": True, "descriptor": entry[0]}

    def dispatch(self, msg: dict[str, Any]) -> dict[str, Any]:
        op = msg.get("op")
        try:
            if op == "PUBLISH":
                return self.publish(msg.get("descriptor"))  # type: ignore[arg-type]
            if op == "GET":
                return self.get(msg.get("key"))
            return {"ok": False, "error": "unknown op"}
        except PublishError as exc:
            log.warning("publish rejected: %s", exc)
            return {"ok": False, "error": str(exc)}

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            if peer is None or not is_lab_address(peer[0]):
                return
            while (msg := await read_msg(reader)) is not None:
                await write_msg(writer, self.dispatch(msg))
        except (ProtocolError, asyncio.TimeoutError, ConnectionError) as exc:
            log.warning("stream %s dropped: %s", peer, exc)
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def start(self) -> asyncio.AbstractServer:
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        log.info("HSDir on %s:%d", self.host, self.bound_port)
        return self._server

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


async def _amain(args: argparse.Namespace) -> None:
    server = await HSDirStore(args.host, args.port).start()
    async with server:
        await server.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser(description="OnionSim HSDir")
    ap.add_argument("--host", default=HSDIR_HOST)
    ap.add_argument("--port", type=int, default=HSDIR_PORT)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [HSDIR] %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_amain(ap.parse_args()))


if __name__ == "__main__":
    main()
