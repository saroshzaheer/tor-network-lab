"""OnionSim test web server: HTTP 127.0.2.1:9001 and self-signed HTTPS 127.0.2.1:9443.

Pages: /, /about, /login (GET form, POST credentials alice / lab-secret), /account
(needs the session cookie set by a successful login), /health, and deterministic download
blobs /blob/<kb> for kb in 50..500 (SHA-256 in the X-Blob-SHA256 header) used by the
correlation experiments.  The server logs the TCP peer it sees: through Tor that is the
exit relay, never the client.

This module also hosts the minimal HTTP/1.1 request parser and response builder shared
with onion_service.py.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import hashlib
import html
import json
import http
import ipaddress
import logging
import os
import secrets
import ssl
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlsplit

try:
    from . import linkem
except ImportError:  # executed as a plain script
    import linkem  # type: ignore[no-redef]

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .cells import require_lab_address

log = logging.getLogger("onionsim.web")

WEB_HOST, HTTP_PORT, HTTPS_PORT = "127.0.2.1", 9001, 9443
BLOB_MIN_KB, BLOB_MAX_KB = 50, 500
MAX_HEADER_BYTES = 16384
MAX_BODY_BYTES = 1 << 20
IDLE_TIMEOUT = 30.0
DEMO_USER, DEMO_PASSWORD = "alice", "lab-secret"


# ------------------------------------------------------------ HTTP helpers

class HttpError(Exception):
    def __init__(self, status: int, message: str = "") -> None:
        super().__init__(message or http.HTTPStatus(status).phrase)
        self.status = status


@dataclass(frozen=True, slots=True)
class HttpRequest:
    method: str
    target: str
    version: str
    headers: dict[str, str]
    body: bytes

    @property
    def path(self) -> str:
        return urlsplit(self.target).path

    @property
    def wants_close(self) -> bool:
        conn = self.headers.get("connection", "").lower()
        return "close" in conn or (self.version == "HTTP/1.0" and "keep-alive" not in conn)


class RequestParser:
    """Incremental HTTP/1.1 request parser (Content-Length bodies only)."""

    def __init__(self, max_body: int = MAX_BODY_BYTES) -> None:
        self.max_body = max_body
        self._buf = bytearray()

    def feed(self, data: bytes) -> list[HttpRequest]:
        self._buf += data
        out: list[HttpRequest] = []
        while True:
            end = self._buf.find(b"\r\n\r\n")
            if end < 0:
                if len(self._buf) > MAX_HEADER_BYTES:
                    raise HttpError(431)
                return out
            if end > MAX_HEADER_BYTES:
                raise HttpError(431)
            lines = bytes(self._buf[:end]).decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                raise HttpError(400, "bad request line")
            headers: dict[str, str] = {}
            for line in lines[1:]:
                name, sep, value = line.partition(":")
                if not sep or not name.strip():
                    raise HttpError(400, "bad header")
                headers[name.strip().lower()] = value.strip()
            if "transfer-encoding" in headers:
                raise HttpError(501, "chunked requests unsupported")
            try:
                length = int(headers.get("content-length", "0"))
            except ValueError:
                raise HttpError(400, "bad content-length") from None
            if length < 0:
                raise HttpError(400, "bad content-length")
            if length > self.max_body:
                raise HttpError(413)
            if len(self._buf) < end + 4 + length:
                return out
            body = bytes(self._buf[end + 4:end + 4 + length])
            del self._buf[:end + 4 + length]
            out.append(HttpRequest(parts[0].upper(), parts[1], parts[2], headers, body))


def build_response(status: int, body: bytes = b"", content_type: str = "text/html; charset=utf-8",
                   headers: Optional[dict[str, str]] = None, keep_alive: bool = True,
                   head_only: bool = False) -> bytes:
    lines = [f"HTTP/1.1 {status} {http.HTTPStatus(status).phrase}",
             f"Content-Type: {content_type}", f"Content-Length: {len(body)}",
             f"Connection: {'keep-alive' if keep_alive else 'close'}",
             "Cache-Control: no-store", "Server: onionsim"]
    lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (b"" if head_only else body)


def error_response(err: HttpError) -> bytes:
    return build_response(err.status, f"<h1>{err.status} {html.escape(str(err))}</h1>".encode(),
                          keep_alive=False)


@lru_cache(maxsize=32)
def blob_bytes(kb: int) -> bytes:
    """Deterministic pseudo-random blob of kb KiB."""
    return hashlib.shake_256(b"onionsim-blob-%d" % kb).digest(kb * 1024)


def blob_response(path: str, keep_alive: bool, head_only: bool = False) -> Optional[bytes]:
    """Serve /blob/<kb>; None when the path is not a blob path."""
    if not path.startswith("/blob/"):
        return None
    tail = path[len("/blob/"):]
    if not tail.isdigit() or not BLOB_MIN_KB <= int(tail) <= BLOB_MAX_KB:
        return build_response(404, b"<h1>blob size must be 50..500 KB</h1>", keep_alive=keep_alive)
    data = blob_bytes(int(tail))
    return build_response(200, data, "application/octet-stream", keep_alive=keep_alive,
                          headers={"X-Blob-SHA256": hashlib.sha256(data).hexdigest()},
                          head_only=head_only)


# --------------------------------------------------------------------- files (download / upload lab)

def _files() -> dict[str, bytes]:
    rows = "".join(f"Region {i:02d}: revenue {100 + (i * 37) % 900}k, churn {((i * 13) % 50) / 10:.1f}%\n" for i in range(18))
    grades = "".join(f"S{i:03d},{40 + (i * 29) % 61}\n" for i in range(120))
    return {"secret-report.txt": ("QUARTERLY REPORT (CONFIDENTIAL)\n" + rows).encode(),
            "grades.csv": ("student,marks\n" + grades).encode(),
            "logo.bin": hashlib.shake_256(b"onionsim-logo").digest(2500)}


FILES: dict[str, bytes] = _files()

# ----------------------------------------------------------------- "sites" (realistic multi-resource pages)
# 40 deterministic websites: an HTML page that references 3-14 sub-resources (scripts, styles, images) of
# realistic, heavy-tailed sizes.  Website-fingerprinting experiments load them like a browser does.
SITE_NAMES = ["news", "mail", "bank", "shop", "video", "forum", "wiki", "maps", "social", "search", "weather", "sports",
              "travel", "music", "jobs", "recipes", "games", "photos", "docs", "cloud", "radio", "school", "health", "gov",
              "dating", "crypto", "blog", "comics", "cars", "pets", "garden", "movies", "books", "art", "science", "chat",
              "events", "tickets", "fitness", "fashion"]


@lru_cache(maxsize=64)
def site_layout(name: str) -> tuple[int, tuple[int, ...]]:
    h = hashlib.sha256(b"site:" + name.encode()).digest()
    n_res = 3 + h[0] % 12
    sizes = []
    for i in range(n_res):
        u = (h[1 + i] + 1) / 257.0
        sizes.append(int(min(180_000, max(600, 2500 * (1.0 / u) ** 0.9))))  # Pareto-like: many small, few big
    html_size = 4000 + (h[20] << 6)
    return html_size, tuple(sizes)


def site_html(name: str) -> bytes:
    html_size, sizes = site_layout(name)
    refs = "".join(f'<script src="/site/{name}/r/{i}"></script>' if i % 3 == 0 else f'<img src="/site/{name}/r/{i}">'
                   for i in range(len(sizes)))
    body = f"<h1>{name}</h1>{refs}<p>".encode()
    filler = hashlib.shake_256(b"html:" + name.encode()).hexdigest(max(0, html_size - len(body)) // 2 + 1).encode()
    return page(name, (body + filler[:max(0, html_size - len(body))]).decode())


def site_resource(name: str, idx: int) -> Optional[bytes]:
    _, sizes = site_layout(name)
    if not 0 <= idx < len(sizes):
        return None
    return hashlib.shake_256(f"res:{name}:{idx}".encode()).digest(sizes[idx])
MAX_UPLOADS, MAX_UPLOAD_BYTES = 64, 256 * 1024
_SAFE_NAME = __import__("re").compile(r"^[A-Za-z0-9._-]{1,60}$")


# --------------------------------------------------------------------- app

_PAGE = ("<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title></head>"
         "<body style=\"font-family:sans-serif;max-width:40em;margin:3em auto\">{body}</body></html>")


def page(title: str, body: str) -> bytes:
    return _PAGE.format(title=html.escape(title), body=body).encode()


class WebApp:
    def __init__(self) -> None:
        self._sessions: dict[str, str] = {}
        self._uploads: dict[str, bytes] = {}

    def handle(self, req: HttpRequest, scheme: str, peer: str = "") -> bytes:
        ka = not req.wants_close
        head = req.method == "HEAD"
        if req.method not in ("GET", "HEAD", "POST"):
            return build_response(405, b"<h1>405</h1>", keep_alive=False,
                                  headers={"Allow": "GET, HEAD, POST"})
        path = req.path
        if req.method != "POST":
            if (blob := blob_response(path, ka, head)) is not None:
                return blob
            if path == "/":
                body = page("OnionLab test site", (
                    f"<h1>OnionLab test site</h1><p>Served over <b>{scheme.upper()}</b> by 127.0.2.1.</p>"
                    "<ul><li><a href=\"/about\">About</a></li><li><a href=\"/login\">Login</a></li>"
                    "<li><a href=\"/blob/50\">50 KB blob</a></li><li><a href=\"/blob/100\">100 KB</a></li>"
                    "<li><a href=\"/blob/250\">250 KB</a></li><li><a href=\"/blob/500\">500 KB</a></li></ul>"))
                return build_response(200, body, keep_alive=ka, head_only=head)
            if path == "/about":
                body = page("About", "<h1>About</h1><p>Isolated loopback lab target for the "
                            "OnionSim experiments. No real users, no real data.</p>")
                return build_response(200, body, keep_alive=ka, head_only=head)
            if path == "/login":
                body = page("Login", (
                    "<h1>Login</h1><form method=\"post\" action=\"/login\">"
                    "<p><label>User <input name=\"username\"></label></p>"
                    "<p><label>Password <input name=\"password\" type=\"password\"></label></p>"
                    "<p><button type=\"submit\">Sign in</button></p></form>"
                    f"<p><small>Demo account: {DEMO_USER} / {DEMO_PASSWORD}</small></p>"))
                return build_response(200, body, keep_alive=ka, head_only=head)
            if path == "/account":
                user = self._sessions.get(self._cookie(req, "sid") or "")
                if user is None:
                    return build_response(302, b"", keep_alive=ka, headers={"Location": "/login"})
                body = page("Account", f"<h1>Account</h1><p>Signed in as <b>{html.escape(user)}</b>.</p>")
                return build_response(200, body, keep_alive=ka, head_only=head)
            if path.startswith("/site/"):
                parts = path.split("/")
                if len(parts) == 3 and parts[2] in SITE_NAMES:
                    return build_response(200, site_html(parts[2]), keep_alive=ka, head_only=head)
                if len(parts) == 5 and parts[2] in SITE_NAMES and parts[3] == "r" and parts[4].isdigit():
                    data = site_resource(parts[2], int(parts[4]))
                    if data is not None:
                        return build_response(200, data, "application/octet-stream", keep_alive=ka, head_only=head)
            if path == "/files/":
                listing = {k: {"size": len(v), "sha256": hashlib.sha256(v).hexdigest()} for k, v in FILES.items()}
                return build_response(200, json.dumps(listing).encode(), "application/json", keep_alive=ka, head_only=head)
            if path.startswith("/files/") and path[7:] in FILES:
                data = FILES[path[7:]]
                return build_response(200, data, "application/octet-stream", keep_alive=ka, head_only=head,
                                      headers={"X-SHA256": hashlib.sha256(data).hexdigest()})
            if path.startswith("/uploads/") and path[9:] in self._uploads:
                data = self._uploads[path[9:]]
                return build_response(200, data, "application/octet-stream", keep_alive=ka, head_only=head,
                                      headers={"X-SHA256": hashlib.sha256(data).hexdigest()})
            if path == "/health":
                return build_response(200, b"ok\n", "text/plain", keep_alive=ka, head_only=head)
            if path == "/whoami":  # what the server learns about the connecting party
                doc = {"peer_ip": peer, "scheme": scheme,
                       "x_forwarded_for": req.headers.get("x-forwarded-for", ""),
                       "user_agent": req.headers.get("user-agent", "")}
                return build_response(200, json.dumps(doc).encode(), "application/json", keep_alive=ka, head_only=head)
            if path == "/fingerprint":  # what a tracker could fingerprint from the headers alone
                keys = ("user-agent", "accept", "accept-language", "accept-encoding")
                seen = {k: req.headers.get(k, "") for k in keys}
                fp = hashlib.sha256("|".join(seen.values()).encode()).hexdigest()[:16]
                return build_response(200, json.dumps({"headers": seen, "fingerprint": fp}).encode(),
                                      "application/json", keep_alive=ka, head_only=head)
            return build_response(404, page("Not found", "<h1>404</h1>"), keep_alive=ka, head_only=head)
        if path == "/echo":
            doc = {"received_bytes": len(req.body), "sha256": hashlib.sha256(req.body).hexdigest(),
                   "text": req.body[:400].decode("utf-8", "replace"), "peer_ip": peer}
            return build_response(200, json.dumps(doc).encode(), "application/json", keep_alive=ka)
        if path == "/upload":
            name = parse_qs(urlsplit(req.target).query).get("name", ["upload.bin"])[0]
            if not _SAFE_NAME.match(name) or len(req.body) > MAX_UPLOAD_BYTES:
                return build_response(400, b'{"error":"bad name or file too large"}', "application/json", keep_alive=ka)
            if len(self._uploads) >= MAX_UPLOADS:
                self._uploads.pop(next(iter(self._uploads)))
            self._uploads[name] = bytes(req.body)
            doc = {"stored": name, "size": len(req.body), "sha256": hashlib.sha256(req.body).hexdigest(), "peer_ip": peer}
            return build_response(201, json.dumps(doc).encode(), "application/json", keep_alive=ka)
        if path != "/login":
            return build_response(404, page("Not found", "<h1>404</h1>"), keep_alive=ka)
        form = parse_qs(req.body.decode("utf-8", "replace"))
        user, password = form.get("username", [""])[0], form.get("password", [""])[0]
        if user == DEMO_USER and secrets.compare_digest(password.encode(), DEMO_PASSWORD.encode()):
            sid = secrets.token_hex(16)
            self._sessions[sid] = user
            return build_response(
                200, page("Welcome", f"<h1>Welcome, {html.escape(user)}</h1><p><a href=\"/account\">"
                          "Account</a></p>"), keep_alive=ka,
                headers={"Set-Cookie": f"sid={sid}; HttpOnly; Path=/"})
        return build_response(401, page("Denied", "<h1>Login failed</h1><p><a href=\"/login\">Retry</a></p>"),
                              keep_alive=ka)

    @staticmethod
    def _cookie(req: HttpRequest, name: str) -> Optional[str]:
        for part in req.headers.get("cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return None


# ------------------------------------------------------------- certificate

def ensure_certificate(cert_dir: Path, host: str = WEB_HOST) -> tuple[Path, Path]:
    """Create (or reuse) a self-signed ECDSA P-256 certificate valid for `host`."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    crt, key_path = cert_dir / "web.crt", cert_dir / "web.key"
    now = dt.datetime.now(dt.timezone.utc)
    if crt.exists() and key_path.exists():
        with contextlib.suppress(ValueError):
            if x509.load_pem_x509_certificate(crt.read_bytes()).not_valid_after_utc > now + dt.timedelta(days=2):
                return crt, key_path
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "onionlab-web.lab")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("onionlab-web.lab"), x509.IPAddress(ipaddress.ip_address(host))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    return crt, key_path


# ------------------------------------------------------------------ server

class WebServer:
    def __init__(self, host: str = WEB_HOST, http_port: int = HTTP_PORT, https_port: int = HTTPS_PORT,
                 cert_dir: Path = Path("certs")) -> None:
        self.host = require_lab_address(host)
        self.http_port, self.https_port = http_port, https_port
        self.cert_dir = cert_dir
        self.app = WebApp()
        self._servers: list[asyncio.AbstractServer] = []

    @property
    def bound_ports(self) -> tuple[int, int]:
        return tuple(s.sockets[0].getsockname()[1] for s in self._servers)  # type: ignore[return-value]

    async def start(self) -> None:
        crt, key = ensure_certificate(self.cert_dir, self.host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(crt, key)
        self._servers = [
            await asyncio.start_server(lambda r, w: self._handle(r, w, "http"), self.host, self.http_port),
            await asyncio.start_server(lambda r, w: self._handle(r, w, "https"), self.host, self.https_port,
                                       ssl=ctx, ssl_handshake_timeout=10),
        ]
        log.info("web server http://%s:%d and https://%s:%d (cert %s)", self.host, self.bound_ports[0],
                 self.host, self.bound_ports[1], crt)

    async def stop(self) -> None:
        for server in self._servers:
            server.close()
        for server in self._servers:
            await server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      scheme: str) -> None:
        peer = (writer.get_extra_info("peername") or ("?", 0))[0]
        writer = linkem.wrap(writer, "Web", peer)
        parser = RequestParser()
        try:
            while True:
                data = await asyncio.wait_for(reader.read(65536), IDLE_TIMEOUT)
                if not data:
                    return
                try:
                    requests = parser.feed(data)
                except HttpError as err:
                    writer.write(error_response(err))
                    await writer.drain()
                    return
                for req in requests:
                    log.info("%s %s %s %s (peer %s)", scheme, req.method, req.path,
                             f"{len(req.body)}B body" if req.body else "", peer)
                    writer.write(self.app.handle(req, scheme, str(peer)))
                    await writer.drain()
                    if req.wants_close:
                        return
        except (asyncio.TimeoutError, ConnectionError, ssl.SSLError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


async def _amain(args: argparse.Namespace) -> None:
    server = WebServer(args.host, args.http_port, args.https_port, args.cert_dir)
    await server.start()
    await asyncio.Event().wait()


def main() -> None:
    ap = argparse.ArgumentParser(description="OnionSim test web server")
    ap.add_argument("--host", default=WEB_HOST)
    ap.add_argument("--http-port", type=int, default=HTTP_PORT)
    ap.add_argument("--https-port", type=int, default=HTTPS_PORT)
    ap.add_argument("--cert-dir", type=Path, default=Path("certs"))
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s [WEB] %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_amain(args))


if __name__ == "__main__":
    main()
