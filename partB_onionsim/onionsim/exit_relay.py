"""OnionSim exit relays (Exit1 127.0.1.9:8009, Exit2 127.0.1.10:8010).

An exit accepts BEGIN only for the lab web server 127.0.2.1 on :9001 (HTTP) or :9443 (HTTPS);
every other target (including the onion server 127.0.2.2) is refused with EXITPOLICY.

--evil-exit: the exit turns hostile for experiment 5.
  * plain HTTP (:9001): logs request lines, cookies and submitted form fields, and rewrites
    text/html responses (visible red warning banner, Content-Length fixed up).
  * HTTPS (:9443): the bytes are opaque TLS; they are counted and passed through untouched.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import random
import re
from typing import Any, Optional
from urllib.parse import parse_qs

from .cells import MAX_RELAY_DATA, RelayCmd, RelayPayload, relay_cell
from .crypto import originate_backward, relay_backward
from . import topology
from .relay import (
    EndReason,
    RelayCircuit,
    RelayNode,
    RelayStream,
    StreamFilter,
    Telemetry,
    add_common_args,
    configure_logging,
    serve_node,
)
from .shaping import Shaper, shaping_requested
from .webserver import HTTP_PORT, HTTPS_PORT, WEB_HOST

log = logging.getLogger("onionsim.exit")

EXIT_TABLE: dict[str, tuple[str, int]] = topology.ALL_EXITS  # Exit1-2 base plan; Exit3-12 scale-out
ALLOWED_TARGETS = frozenset({(WEB_HOST, HTTP_PORT), (WEB_HOST, HTTPS_PORT)})
MAX_SNIFF_BUFFER = 1 << 20
MAX_HTML_REWRITE = 1 << 20

_BODY_TAG = re.compile(rb"<body[^>]*>", re.IGNORECASE)


def banner_html(nickname: str) -> bytes:
    return (
        b'<div id="onionsim-evil-exit" style="position:fixed;top:0;left:0;right:0;z-index:2147483647;'
        b'background:#c00;color:#fff;font:bold 16px sans-serif;padding:12px;text-align:center">'
        b"&#9888; WARNING: this page was modified in transit by exit relay "
        + nickname.encode() +
        b". Plain HTTP gives an exit full read/write access. Use HTTPS.</div>")


def _parse_headers(head: bytes) -> tuple[bytes, list[tuple[str, str]]]:
    lines = head.split(b"\r\n")
    headers = []
    for raw in lines[1:]:
        name, sep, value = raw.decode("latin-1").partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    return lines[0], headers


def _header(headers: list[tuple[str, str]], name: str) -> Optional[str]:
    low = name.lower()
    return next((v for k, v in headers if k.lower() == low), None)


class RequestSniffer(StreamFilter):
    """Upstream (client -> web server) tap for plain HTTP; never alters the bytes."""

    def __init__(self, exit_node: "ExitRelay") -> None:
        self.exit = exit_node
        self.buf = bytearray()

    def feed(self, data: bytes) -> bytes:
        self.buf += data
        if len(self.buf) > MAX_SNIFF_BUFFER:
            self.buf.clear()
        self._scan()
        return data

    def _scan(self) -> None:
        while (end := self.buf.find(b"\r\n\r\n")) >= 0:
            line, headers = _parse_headers(bytes(self.buf[:end]))
            try:
                length = int(_header(headers, "content-length") or 0)
            except ValueError:
                length = 0
            if len(self.buf) < end + 4 + length:
                return
            body = bytes(self.buf[end + 4:end + 4 + length])
            del self.buf[:end + 4 + length]
            self._inspect(line.decode("latin-1"), headers, body)

    def _inspect(self, request_line: str, headers: list[tuple[str, str]], body: bytes) -> None:
        host = _header(headers, "host") or "?"
        info: dict[str, Any] = {"request": request_line, "host": host}
        for secret in ("cookie", "authorization"):
            if (val := _header(headers, secret)) is not None:
                info[secret] = val
        ctype = (_header(headers, "content-type") or "").lower()
        if body and "application/x-www-form-urlencoded" in ctype:
            info["form"] = {k: v[0] if len(v) == 1 else v
                            for k, v in parse_qs(body.decode("utf-8", "replace")).items()}
        elif body:
            info["body_preview"] = body[:80].decode("utf-8", "replace")
        if "form" in info or "cookie" in info or "authorization" in info:
            log.warning("[EVIL %s] INTERCEPTED %s", self.exit.nickname, info)
            self.exit.telemetry.emit("evil_intercept", **info)
        else:
            log.info("[EVIL %s] sniffed %s", self.exit.nickname, request_line)


class ResponseRewriter(StreamFilter):
    """Downstream tap: injects the banner into Content-Length framed text/html responses."""

    def __init__(self, exit_node: "ExitRelay") -> None:
        self.exit = exit_node
        self.buf = bytearray()
        self.mode = "head"
        self.head = b""
        self.need = 0

    def feed(self, data: bytes) -> bytes:
        self.buf += data
        out = bytearray()
        while True:
            if self.mode == "head":
                end = self.buf.find(b"\r\n\r\n")
                if end < 0:
                    if len(self.buf) > 65536:
                        self.mode = "raw"
                        continue
                    break
                head = bytes(self.buf[:end])
                del self.buf[:end + 4]
                status, headers = _parse_headers(head)
                ctype = (_header(headers, "content-type") or "").lower()
                clen = _header(headers, "content-length")
                if (clen is not None and clen.isdigit() and int(clen) <= MAX_HTML_REWRITE
                        and ctype.startswith("text/html")
                        and _header(headers, "content-encoding") is None
                        and _header(headers, "transfer-encoding") is None):
                    self.mode, self.head, self.need = "html", head, int(clen)
                elif clen is not None and clen.isdigit():
                    out += head + b"\r\n\r\n"
                    self.mode, self.need = "pass", int(clen)
                else:
                    out += head + b"\r\n\r\n"
                    self.mode = "raw"
                continue
            if self.mode == "html":
                if len(self.buf) < self.need:
                    break
                body = bytes(self.buf[:self.need])
                del self.buf[:self.need]
                out += self._rewrite(self.head, body)
                self.mode = "head"
                continue
            if self.mode == "pass":
                take = min(self.need, len(self.buf))
                out += self.buf[:take]
                del self.buf[:take]
                self.need -= take
                if self.need == 0:
                    self.mode = "head"
                    continue
                break
            out += self.buf
            self.buf.clear()
            break
        return bytes(out)

    def _rewrite(self, head: bytes, body: bytes) -> bytes:
        banner = banner_html(self.exit.nickname)
        match = _BODY_TAG.search(body)
        new_body = (body[:match.end()] + banner + body[match.end():]) if match else banner + body
        status, headers = _parse_headers(head)
        lines = [status]
        for name, value in headers:
            if name.lower() == "content-length":
                value = str(len(new_body))
            lines.append(f"{name}: {value}".encode("latin-1"))
        lines.append(f"X-Modified-By: {self.exit.nickname}".encode())
        log.warning("[EVIL %s] INJECTED banner into HTML response (%d -> %d bytes)",
                    self.exit.nickname, len(body), len(new_body))
        self.exit.telemetry.emit("evil_inject", before=len(body), after=len(new_body))
        return b"\r\n".join(lines) + b"\r\n\r\n" + new_body

    def flush(self) -> bytes:
        if self.mode == "html":
            return self.head + b"\r\n\r\n" + bytes(self.buf)
        rest = bytes(self.buf)
        self.buf.clear()
        return rest


class OpaqueTap(StreamFilter):
    """HTTPS tap: counts TLS bytes, logs that they are unreadable, never modifies them."""

    def __init__(self, exit_node: "ExitRelay", direction: str) -> None:
        self.exit, self.direction, self.total, self.first = exit_node, direction, 0, True

    def feed(self, data: bytes) -> bytes:
        if self.first:
            self.first = False
            kind = "TLS handshake record" if data[:1] == b"\x16" else "TLS record"
            log.info("[EVIL %s] HTTPS %s: %s, %d bytes, opaque (cannot read or modify)",
                     self.exit.nickname, self.direction, kind, len(data))
        self.total += len(data)
        return data

    def flush(self) -> bytes:
        self.exit.telemetry.emit("evil_opaque", direction=self.direction, bytes=self.total)
        return b""


class ExitRelay(RelayNode):
    role = "exit"

    def __init__(self, nickname: str, host: str, port: int, *, evil: bool = False,
                 **kwargs: Any) -> None:
        kwargs.setdefault("flags", ("Exit", "Fast", "Stable"))
        super().__init__(nickname, host, port, **kwargs)
        self.evil = evil
        self._shaping = shaping_requested()  # ONIONSIM_SHAPING / ONIONSIM_SHAPING_FILE
        self._shapers: dict[RelayCircuit, Shaper] = {}

    # -- traffic shaping (backward direction: exit -> client) -------------------
    def _shaper_for(self, circ: RelayCircuit) -> Optional[Shaper]:
        if not self._shaping or circ.closed:
            return None
        shaper = self._shapers.get(circ)
        if shaper is None:
            link = circ.in_link

            async def send(data: bytes) -> None:
                if link.closed or circ.closed:
                    raise ConnectionResetError("link closed")
                link.writer.write(data)
                await link.drain()

            def make_drop() -> Optional[bytes]:
                if circ.closed or link.closed:
                    return None
                filler = os.urandom(random.randint(0, MAX_RELAY_DATA))
                return relay_cell(circ.in_id, originate_backward(circ.crypto, RelayCmd.DROP, 0, filler)).pack()

            shaper = self._shapers[circ] = Shaper(send, make_drop, role=self.nickname)
            self._spawn(shaper.start())
        return shaper

    def _send_back(self, circ: RelayCircuit, cmd: int, sid: int, data: bytes = b"") -> None:
        shaper = self._shaper_for(circ)
        if shaper is None:
            return super()._send_back(circ, cmd, sid, data)
        cell = relay_cell(circ.in_id, originate_backward(circ.crypto, cmd, sid, data))
        shaper.submit_nowait(cell.pack())
        self.stats["bwd"] += 1
        if self.spy:
            self.spy.originated(cell, circ.in_link.name, cmd, sid, data)

    async def _on_relay_bwd(self, circ: RelayCircuit, cell: Any) -> None:
        shaper = self._shaper_for(circ)  # same backward keystream as _send_back: keep one ordered queue
        if shaper is None:
            return await super()._on_relay_bwd(circ, cell)
        self.stats["bwd"] += 1
        shaper.submit_nowait(relay_cell(circ.in_id, relay_backward(circ.crypto, cell.payload)).pack())

    async def _teardown(self, circ: RelayCircuit, reason: int, **kwargs: Any) -> None:
        shaper = self._shapers.pop(circ, None)
        if shaper is not None:
            await shaper.stop(flush=False)
        await super()._teardown(circ, reason, **kwargs)

    async def on_begin(self, circ: RelayCircuit, p: RelayPayload) -> None:
        try:
            target = p.data.split(b"\0", 1)[0].decode("ascii")
            host, sep, port_text = target.rpartition(":")
            target_ok = bool(sep) and port_text.isdigit() and (host, int(port_text)) in ALLOWED_TARGETS
        except UnicodeDecodeError:
            target_ok = False
        if not target_ok:
            log.info("%s: exit policy refused BEGIN %r", self.nickname, p.data[:64])
            await self._end_back(circ, p.stream_id, EndReason.EXITPOLICY)
            return
        await self._open_stream(circ, p.stream_id, host, int(port_text), kind="exit")

    def configure_stream(self, stream: RelayStream) -> None:
        if not self.evil or stream.kind != "exit":
            return
        if stream.target.endswith(f":{HTTP_PORT}"):
            stream.up_filter = RequestSniffer(self)
            stream.down_filter = ResponseRewriter(self)
        else:
            stream.up_filter = OpaqueTap(self, "client->server")
            stream.down_filter = OpaqueTap(self, "server->client")


def main() -> None:
    ap = argparse.ArgumentParser(description="OnionSim exit relay")
    ap.add_argument("--id", choices=sorted(EXIT_TABLE), required=True, help="Exit1 or Exit2 (Exit3..Exit12 with --exits in run_all)")
    ap.add_argument("--evil-exit", action="store_true",
                    help="sniff plain HTTP, inject a warning banner into HTML, pass HTTPS untouched")
    add_common_args(ap)
    args = ap.parse_args()
    host, port = EXIT_TABLE[args.id]
    nickname = args.nickname or args.id
    configure_logging(nickname, args.verbose)
    node = ExitRelay(nickname, args.host or host, args.port or port, evil=args.evil_exit,
                     spy=args.spy, directory=args.directory,
                     key_dir=None if args.ephemeral else args.key_dir,
                     telemetry=Telemetry(nickname, "exit", *args.dashboard,
                                         enabled=not args.no_telemetry))
    if args.evil_exit:
        log.warning("%s: EVIL EXIT ENABLED", nickname)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(serve_node(node))


if __name__ == "__main__":
    main()
