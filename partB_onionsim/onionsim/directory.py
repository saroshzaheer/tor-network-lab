"""Directory authority (127.0.0.10:7000): relay registration + Ed25519-signed JSON consensus.

Protocol: 4-byte length-prefixed JSON over TCP.
  {"op":"REGISTER","descriptor":{...},"sig":hex}  -> {"ok":true,"node_id":hex}
  {"op":"GET_CONSENSUS"}                          -> {"ok":true,"consensus":{"consensus":{...},"signature":hex}}
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import logging
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .cells import (
    ProtocolError,
    is_lab_address,
    read_msg,
    require_lab_address,
    write_msg,
)
from .crypto import canonical_json, raw_public

log = logging.getLogger("onionsim.directory")

DIR_HOST, DIR_PORT = "127.0.0.10", 7000
RELAY_TTL = 3600
CONSENSUS_LIFETIME = 3600
CONSENSUS_REFRESH = 60
MAX_CLOCK_SKEW = 3600
ALLOWED_FLAGS = frozenset({"Guard", "Exit", "Fast", "Stable"})
_NICK_RE = re.compile(r"^[A-Za-z0-9]{1,19}$")
_RELAY_SIG_CTX = b"onionsim-relay-desc-v1"
_CONSENSUS_SIG_CTX = b"onionsim-consensus-v1"


class RegistrationError(ValueError):
    """Relay registration rejected."""


class ConsensusError(ValueError):
    """Consensus failed verification."""


# --------------------------------------------------------- relay descriptors

@dataclass(frozen=True, slots=True)
class RelayDescriptor:
    nickname: str
    address: str
    port: int
    identity: bytes   # Ed25519 public key
    onion_key: bytes  # X25519 public key used by ntor
    flags: tuple[str, ...]
    bandwidth: int
    published: int

    @property
    def node_id(self) -> bytes:
        return hashlib.sha256(self.identity).digest()[:20]

    def body(self) -> dict[str, Any]:
        return {"nickname": self.nickname, "address": self.address, "port": self.port,
                "identity": self.identity.hex(), "onion_key": self.onion_key.hex(),
                "flags": sorted(self.flags), "bandwidth": self.bandwidth,
                "published": self.published}

    def sign(self, identity_priv: Ed25519PrivateKey) -> dict[str, Any]:
        """Build the REGISTER message for this descriptor."""
        if raw_public(identity_priv) != self.identity:
            raise RegistrationError("identity key mismatch")
        body = self.body()
        sig = identity_priv.sign(_RELAY_SIG_CTX + canonical_json(body))
        return {"op": "REGISTER", "descriptor": body, "sig": sig.hex()}

    @classmethod
    def from_wire(cls, msg: dict[str, Any], now: Optional[float] = None) -> "RelayDescriptor":
        """Validate and signature-check a REGISTER message."""
        body, sig_hex = msg.get("descriptor"), msg.get("sig")
        if not isinstance(body, dict) or not isinstance(sig_hex, str):
            raise RegistrationError("malformed registration")
        try:
            nickname, address = body["nickname"], body["address"]
            port, bandwidth, published = body["port"], body["bandwidth"], body["published"]
            identity = bytes.fromhex(body["identity"])
            onion_key = bytes.fromhex(body["onion_key"])
            flags, sig = body["flags"], bytes.fromhex(sig_hex)
        except (KeyError, TypeError, ValueError) as exc:
            raise RegistrationError("malformed registration fields") from exc
        if not isinstance(nickname, str) or not _NICK_RE.match(nickname):
            raise RegistrationError("bad nickname")
        if not isinstance(address, str) or not is_lab_address(address):
            raise RegistrationError("address outside 127.0.x.x lab range")
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (port, bandwidth, published)):
            raise RegistrationError("port/bandwidth/published must be integers")
        if not 1024 <= port <= 65535 or not 0 <= bandwidth <= 10**9:
            raise RegistrationError("port or bandwidth out of range")
        if len(identity) != 32 or len(onion_key) != 32 or len(sig) != 64:
            raise RegistrationError("bad key or signature length")
        if (not isinstance(flags, list) or not all(isinstance(f, str) for f in flags)
                or not set(flags) <= ALLOWED_FLAGS):
            raise RegistrationError("bad flags")
        if abs((time.time() if now is None else now) - published) > MAX_CLOCK_SKEW:
            raise RegistrationError("stale or future timestamp")
        try:
            Ed25519PublicKey.from_public_bytes(identity).verify(
                sig, _RELAY_SIG_CTX + canonical_json(body))
        except InvalidSignature as exc:
            raise RegistrationError("bad registration signature") from exc
        return cls(nickname, address, port, identity, onion_key,
                   tuple(sorted(set(flags))), bandwidth, published)


# ----------------------------------------------------------- consensus verify

def verify_consensus(doc: dict[str, Any], authority_pub: bytes,
                     now: Optional[float] = None) -> dict[str, Any]:
    """Client: check the pinned authority's signature and freshness; return the body."""
    try:
        body, sig = doc["consensus"], bytes.fromhex(doc["signature"])
        if bytes.fromhex(body["authority"]) != authority_pub:
            raise ConsensusError("consensus signed by unpinned authority")
        Ed25519PublicKey.from_public_bytes(authority_pub).verify(
            sig, _CONSENSUS_SIG_CTX + canonical_json(body))
        valid_after, fresh_until = body["valid_after"], body["fresh_until"]
    except InvalidSignature as exc:
        raise ConsensusError("bad consensus signature") from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise ConsensusError("malformed consensus") from exc
    t = time.time() if now is None else now
    if not valid_after - MAX_CLOCK_SKEW <= t <= fresh_until + MAX_CLOCK_SKEW:
        raise ConsensusError("consensus expired or not yet valid")
    return body


def load_or_create_key(path: Optional[Path]) -> Ed25519PrivateKey:
    """Persist the authority seed (hex) so clients can pin its public key."""
    if path is None:
        return Ed25519PrivateKey.generate()
    if path.exists():
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(path.read_text().strip()))
    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(seed.hex())
    return key


# ------------------------------------------------------------------ authority

class DirectoryAuthority:
    def __init__(self, signing_key: Ed25519PrivateKey, host: str = DIR_HOST,
                 port: int = DIR_PORT, relay_ttl: int = RELAY_TTL) -> None:
        self.host = require_lab_address(host)
        self.port = port
        self.relay_ttl = relay_ttl
        self._key = signing_key
        self.authority_pub = raw_public(signing_key)
        self._relays: dict[bytes, tuple[RelayDescriptor, float]] = {}
        self._cached: Optional[dict[str, Any]] = None
        self._cached_at = 0.0
        self._server: Optional[asyncio.AbstractServer] = None

    @property
    def bound_port(self) -> int:
        assert self._server is not None and self._server.sockets
        return self._server.sockets[0].getsockname()[1]

    def register(self, msg: dict[str, Any], now: Optional[float] = None) -> dict[str, Any]:
        t = time.time() if now is None else now
        desc = RelayDescriptor.from_wire(msg, t)
        for other, _ in self._relays.values():
            if other.nickname == desc.nickname and other.node_id != desc.node_id:
                raise RegistrationError("nickname already used by another identity")
        self._relays[desc.node_id] = (desc, t)
        self._cached = None
        log.info("registered %s %s:%d flags=%s", desc.nickname, desc.address, desc.port,
                 ",".join(desc.flags))
        return {"ok": True, "node_id": desc.node_id.hex()}

    def build_consensus(self, now: Optional[float] = None) -> dict[str, Any]:
        t = time.time() if now is None else now
        if self._cached is not None and t - self._cached_at < CONSENSUS_REFRESH:
            return self._cached
        for nid in [n for n, (_, seen) in self._relays.items() if t - seen > self.relay_ttl]:
            del self._relays[nid]
        relays = [{"nickname": d.nickname, "node_id": d.node_id.hex(), "address": d.address,
                   "port": d.port, "identity": d.identity.hex(), "onion_key": d.onion_key.hex(),
                   "flags": sorted(d.flags), "bandwidth": d.bandwidth}
                  for d, _ in sorted(self._relays.values(), key=lambda e: e[0].nickname)]
        body = {"version": 1, "authority": self.authority_pub.hex(), "valid_after": int(t),
                "fresh_until": int(t) + CONSENSUS_LIFETIME, "relays": relays}
        sig = self._key.sign(_CONSENSUS_SIG_CTX + canonical_json(body))
        self._cached, self._cached_at = {"consensus": body, "signature": sig.hex()}, t
        return self._cached

    def dispatch(self, msg: dict[str, Any]) -> dict[str, Any]:
        op = msg.get("op")
        try:
            if op == "REGISTER":
                return self.register(msg)
            if op == "GET_CONSENSUS":
                return {"ok": True, "consensus": self.build_consensus()}
            return {"ok": False, "error": "unknown op"}
        except RegistrationError as exc:
            log.warning("registration rejected: %s", exc)
            return {"ok": False, "error": str(exc)}

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            if peer is None or not is_lab_address(peer[0]):
                return
            while (msg := await read_msg(reader)) is not None:
                await write_msg(writer, self.dispatch(msg))
        except (ProtocolError, asyncio.TimeoutError, ConnectionError) as exc:
            log.warning("connection %s dropped: %s", peer, exc)
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def start(self) -> asyncio.AbstractServer:
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        log.info("directory authority on %s:%d key=%s", self.host, self.bound_port,
                 self.authority_pub.hex())
        return self._server

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


async def _amain(args: argparse.Namespace) -> None:
    auth = DirectoryAuthority(load_or_create_key(args.key_file), args.host, args.port)
    server = await auth.start()
    print(f"authority_pub={auth.authority_pub.hex()}", flush=True)
    async with server:
        await server.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser(description="OnionSim directory authority")
    ap.add_argument("--host", default=DIR_HOST)
    ap.add_argument("--port", type=int, default=DIR_PORT)
    ap.add_argument("--key-file", type=Path, default=None, help="persist authority seed here")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [DIR] %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_amain(ap.parse_args()))


if __name__ == "__main__":
    main()
