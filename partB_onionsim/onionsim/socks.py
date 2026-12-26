"""OnionSim SOCKS5 front door: any application can use the lab network like Tor's SocksPort.

    python -m onionsim.socks --authority-key-file run/authority.key
    curl --socks5-hostname 127.0.4.2:9050 http://127.0.2.1:9001/whoami      # server sees the EXIT, not you
    curl --socks5-hostname 127.0.4.2:9050 --proxy-user alice:x ...          # own circuit per username (stream isolation)

Why it matters: an application that does NOT go through this proxy is not anonymised at all; the web server
sees its real address (compare `curl http://127.0.2.1:9001/whoami` with and without --socks5-hostname).
Features: SOCKS5 no-auth and user/pass (the username is only an isolation key), per-key circuit isolation,
circuit rotation after --max-circuit-age seconds, optional --https-only, loopback bind only.
The exit policy still applies: only the lab web server 127.0.2.1:9001/9443 is reachable.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import struct
import time
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple

from .client import (CLIENT_PREFIX, ClientCircuit, ClientError, OnionClient, StreamRefused, load_authority_pub, parse_hops)
from .cells import require_lab_address
from .directory import DIR_HOST, DIR_PORT
from .relay import parse_hostport

log = logging.getLogger("onionsim.socks")
SOCKS_HOST, SOCKS_PORT = "127.0.4.2", 9050
REP_OK, REP_FAIL, REP_NOT_ALLOWED, REP_HOST_UNREACH, REP_REFUSED, REP_CMD, REP_ATYP = 0, 1, 2, 4, 5, 7, 8
ALIASES = {"web.onionlab": "127.0.2.1", "onionlab.test": "127.0.2.1"}  # resolved by the *exit side* in real Tor


class SocksProxy:
    def __init__(self, authority_pub: bytes, *, client_index: int = 40, directory: Tuple[str, int] = (DIR_HOST, DIR_PORT),
                 max_circuit_age: float = 600.0, https_only: bool = False, ca_cert: Optional[Path] = None,
                 hops: Optional[int] = None) -> None:
        self.hops = hops
        self.authority_pub, self.directory = authority_pub, directory
        self.src_ip = require_lab_address(f"{CLIENT_PREFIX}{client_index}")
        self.max_age, self.https_only, self.ca_cert = max_circuit_age, https_only, ca_cert
        self._clients: Dict[str, Tuple[OnionClient, float]] = {}
        self._lock = asyncio.Lock()
        self.stats = {"connections": 0, "refused": 0, "circuits": 0}

    async def circuit_for(self, key: str) -> ClientCircuit:
        async with self._lock:
            entry = self._clients.get(key)
            if entry is None or time.monotonic() - entry[1] > self.max_age:
                if entry is not None:
                    await entry[0].shutdown()
                oc = OnionClient(self.src_ip, self.authority_pub, directory=self.directory, ca_cert=self.ca_cert, hops=self.hops)
                await oc.bootstrap()
                entry = (oc, time.monotonic())
                self._clients[key] = entry
                self.stats["circuits"] += 1
            return await entry[0].ordinary_circuit()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            key = await self._negotiate(reader, writer)
            host, port = await self._request(reader)
            target = ALIASES.get(host, host)
            if self.https_only and port != 9443:
                self.stats["refused"] += 1
                return await self._reply(writer, REP_NOT_ALLOWED)
            try:
                circ = await self.circuit_for(key)
                stream = await circ.open_stream(f"{target}:{port}")
            except StreamRefused:
                self.stats["refused"] += 1
                return await self._reply(writer, REP_NOT_ALLOWED)
            except (ClientError, OSError, asyncio.TimeoutError) as exc:
                log.warning("connect %s:%s failed: %r", target, port, exc)
                return await self._reply(writer, REP_FAIL)
            await self._reply(writer, REP_OK)
            self.stats["connections"] += 1
            await self._pipe(reader, writer, stream)
        except (asyncio.IncompleteReadError, ConnectionError, ValueError, OSError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    async def _negotiate(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> str:
        ver, n = struct.unpack("!BB", await r.readexactly(2))
        methods = await r.readexactly(n)
        if ver != 5:
            raise ValueError("not SOCKS5")
        if 2 in methods:  # user/pass: only used as an isolation key, never verified
            w.write(b"\x05\x02")
            await w.drain()
            _v, ulen = struct.unpack("!BB", await r.readexactly(2))
            user = (await r.readexactly(ulen)).decode("utf-8", "replace")
            plen = (await r.readexactly(1))[0]
            await r.readexactly(plen)
            w.write(b"\x01\x00")
            await w.drain()
            return f"user:{user}"
        if 0 not in methods:
            w.write(b"\x05\xff")
            await w.drain()
            raise ValueError("no acceptable auth method")
        w.write(b"\x05\x00")
        await w.drain()
        return "default"

    async def _request(self, r: asyncio.StreamReader) -> Tuple[str, int]:
        ver, cmd, _rsv, atyp = struct.unpack("!BBBB", await r.readexactly(4))
        if ver != 5 or cmd != 1:
            raise ValueError("only CONNECT is supported")
        if atyp == 1:
            host = ".".join(map(str, await r.readexactly(4)))
        elif atyp == 3:
            host = (await r.readexactly((await r.readexactly(1))[0])).decode("ascii", "replace")
        else:
            raise ValueError("unsupported address type")
        (port,) = struct.unpack("!H", await r.readexactly(2))
        return host, port

    @staticmethod
    async def _reply(w: asyncio.StreamWriter, code: int) -> None:
        w.write(struct.pack("!BBBBIH", 5, code, 0, 1, 0, 0))
        await w.drain()

    @staticmethod
    async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, stream) -> None:
        async def up() -> None:
            while data := await reader.read(4096):
                await stream.write(data)

        async def down() -> None:
            while data := await stream.read():
                writer.write(data)
                await writer.drain()

        tasks = [asyncio.create_task(up()), asyncio.create_task(down())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            with contextlib.suppress(Exception):
                await stream.close()

    async def serve(self, host: str = SOCKS_HOST, port: int = SOCKS_PORT) -> None:
        if not host.startswith("127."):
            raise SystemExit("refusing to bind a non-loopback address (lab isolation)")
        server = await asyncio.start_server(self.handle, host, port)
        log.info("SOCKS5 on %s:%d (client source %s)", host, port, self.src_ip)
        async with server:
            await server.serve_forever()


def main(argv: Optional[Sequence[str]] = None) -> None:
    ap = argparse.ArgumentParser(description="OnionSim SOCKS5 proxy")
    ap.add_argument("--host", default=SOCKS_HOST)
    ap.add_argument("--port", type=int, default=SOCKS_PORT)
    ap.add_argument("--client-index", type=int, default=40, help="source address 127.0.3.N (1-40)")
    ap.add_argument("--authority-pub")
    ap.add_argument("--authority-key-file", type=Path)
    ap.add_argument("--directory", type=parse_hostport, default=(DIR_HOST, DIR_PORT))
    ap.add_argument("--max-circuit-age", type=float, default=600.0)
    ap.add_argument("--https-only", action="store_true")
    ap.add_argument("--hops", default=None, help="3-6 or 'random'")
    ap.add_argument("--ca-cert", type=Path)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(asctime)s [SOCKS] %(message)s")
    pub = load_authority_pub(a.authority_pub, a.authority_key_file)
    proxy = SocksProxy(pub, client_index=a.client_index, directory=a.directory, max_circuit_age=a.max_circuit_age,
                       https_only=a.https_only, ca_cert=a.ca_cert, hops=parse_hops(a.hops))
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(proxy.serve(a.host, a.port))


if __name__ == "__main__":
    main()
