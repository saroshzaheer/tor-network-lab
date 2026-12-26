"""OnionSim cell codec: fixed 512-byte cells, 507-byte RELAY payloads, digests,
DROP padding cells, and length-prefixed JSON framing for directory streams.

Wire format (locked):
  Cell   : CircID(4, BE) | CMD(1) | Payload(507)
  Relay  : RelCmd(1) | StreamID(2) | Digest(4) | Length(2) | Data(<=498) | random pad
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Optional

CELL_LEN = 512
HEADER_LEN = 5
PAYLOAD_LEN = CELL_LEN - HEADER_LEN  # 507
RELAY_HEADER_LEN = 9
MAX_RELAY_DATA = PAYLOAD_LEN - RELAY_HEADER_LEN  # 498
DIGEST_LEN = 4
DIGEST_OFFSET = 3
MAX_CIRC_ID = 0xFFFFFFFF
MAX_STREAM_ID = 0xFFFF

LAB_NETWORK = ipaddress.ip_network("127.0.0.0/16")
MAX_MSG_LEN = 65536

_CELL_HDR = struct.Struct(">IB")
_RELAY_HDR = struct.Struct(">BH4sH")


class CellCmd(IntEnum):
    CREATE = 1
    CREATED = 2
    RELAY = 3
    DESTROY = 4


class RelayCmd(IntEnum):
    BEGIN = 1
    DATA = 2
    END = 3
    CONNECTED = 4
    EXTEND = 5
    EXTENDED = 6
    DROP = 7
    BEGIN_DIR = 8
    ESTABLISH_INTRO = 9
    INTRO_ESTABLISHED = 10
    ESTABLISH_RENDEZVOUS = 11
    RENDEZVOUS_ESTABLISHED = 12
    INTRODUCE1 = 13
    INTRODUCE2 = 14
    RENDEZVOUS1 = 15
    RENDEZVOUS2 = 16


class CellError(ValueError):
    """Malformed cell or relay payload."""


class ProtocolError(ValueError):
    """Malformed or oversized framed message."""


class IsolationError(Exception):
    """Address outside the 127.0.x.x lab range."""


# ----------------------------------------------------------------- cells

@dataclass(frozen=True, slots=True)
class Cell:
    circ_id: int
    cmd: int
    payload: bytes = b""

    def pack(self) -> bytes:
        if not 0 <= self.circ_id <= MAX_CIRC_ID:
            raise CellError(f"circ_id out of range: {self.circ_id}")
        try:
            cmd = CellCmd(self.cmd)
        except ValueError:
            raise CellError(f"unknown cell command: {self.cmd}") from None
        if len(self.payload) > PAYLOAD_LEN:
            raise CellError(f"payload {len(self.payload)}B exceeds {PAYLOAD_LEN}B")
        return _CELL_HDR.pack(self.circ_id, cmd) + bytes(self.payload).ljust(PAYLOAD_LEN, b"\x00")

    @classmethod
    def unpack(cls, raw: bytes) -> "Cell":
        if len(raw) != CELL_LEN:
            raise CellError(f"cell must be {CELL_LEN}B, got {len(raw)}B")
        circ_id, cmd = _CELL_HDR.unpack_from(raw)
        try:
            CellCmd(cmd)
        except ValueError:
            raise CellError(f"unknown cell command: {cmd}") from None
        return cls(circ_id, cmd, bytes(raw[HEADER_LEN:]))


def relay_cell(circ_id: int, payload: bytes) -> Cell:
    """Wrap an (already layer-encrypted) 507-byte payload in a RELAY cell."""
    if len(payload) != PAYLOAD_LEN:
        raise CellError(f"relay payload must be {PAYLOAD_LEN}B, got {len(payload)}B")
    return Cell(circ_id, CellCmd.RELAY, payload)


async def read_cell(reader: asyncio.StreamReader) -> Optional[Cell]:
    """Read one cell; return None on clean EOF."""
    try:
        raw = await reader.readexactly(CELL_LEN)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise CellError("truncated cell") from exc
    return Cell.unpack(raw)


async def write_cell(writer: asyncio.StreamWriter, cell: Cell) -> None:
    writer.write(cell.pack())
    await writer.drain()


# --------------------------------------------------------- relay payloads

@dataclass(frozen=True, slots=True)
class RelayPayload:
    rel_cmd: int
    stream_id: int
    digest: bytes
    data: bytes


def pack_relay(rel_cmd: int, stream_id: int, data: bytes = b"",
               digest: bytes = bytes(DIGEST_LEN)) -> bytes:
    """Serialise a relay payload to exactly 507 bytes with random padding."""
    try:
        rel_cmd = RelayCmd(rel_cmd)
    except ValueError:
        raise CellError(f"unknown relay command: {rel_cmd}") from None
    if not 0 <= stream_id <= MAX_STREAM_ID:
        raise CellError(f"stream_id out of range: {stream_id}")
    if len(data) > MAX_RELAY_DATA:
        raise CellError(f"relay data {len(data)}B exceeds {MAX_RELAY_DATA}B")
    if len(digest) != DIGEST_LEN:
        raise CellError("digest must be 4 bytes")
    body = _RELAY_HDR.pack(rel_cmd, stream_id, digest, len(data)) + data
    return body + os.urandom(PAYLOAD_LEN - len(body))


def parse_relay(payload: bytes) -> RelayPayload:
    """Parse a plaintext relay payload (does not verify the digest)."""
    if len(payload) != PAYLOAD_LEN:
        raise CellError(f"relay payload must be {PAYLOAD_LEN}B, got {len(payload)}B")
    rel_cmd, stream_id, digest, length = _RELAY_HDR.unpack_from(payload)
    try:
        RelayCmd(rel_cmd)
    except ValueError:
        raise CellError(f"unknown relay command: {rel_cmd}") from None
    if length > MAX_RELAY_DATA:
        raise CellError(f"relay length {length} exceeds {MAX_RELAY_DATA}")
    return RelayPayload(rel_cmd, stream_id, digest,
                        bytes(payload[RELAY_HEADER_LEN:RELAY_HEADER_LEN + length]))


def compute_digest(key: bytes, payload: bytes) -> bytes:
    """4-byte truncated HMAC-SHA256 over the payload with the digest field zeroed."""
    if len(payload) != PAYLOAD_LEN:
        raise CellError(f"relay payload must be {PAYLOAD_LEN}B, got {len(payload)}B")
    zeroed = payload[:DIGEST_OFFSET] + bytes(DIGEST_LEN) + payload[DIGEST_OFFSET + DIGEST_LEN:]
    return hmac.new(key, zeroed, hashlib.sha256).digest()[:DIGEST_LEN]


def verify_digest(key: bytes, payload: bytes) -> bool:
    if len(payload) != PAYLOAD_LEN:
        return False
    got = payload[DIGEST_OFFSET:DIGEST_OFFSET + DIGEST_LEN]
    return hmac.compare_digest(got, compute_digest(key, payload))


def seal_relay(key: bytes, rel_cmd: int, stream_id: int, data: bytes = b"") -> bytes:
    """Build a 507-byte relay payload carrying a valid digest for `key`."""
    raw = pack_relay(rel_cmd, stream_id, data)
    return (raw[:DIGEST_OFFSET] + compute_digest(key, raw)
            + raw[DIGEST_OFFSET + DIGEST_LEN:])


def recognize(key: bytes, payload: bytes) -> Optional[RelayPayload]:
    """Return the parsed payload if its digest matches `key`, else None."""
    if not verify_digest(key, payload):
        return None
    try:
        return parse_relay(payload)
    except CellError:
        return None


def drop_payload(key: bytes, data_len: Optional[int] = None) -> bytes:
    """Dummy DROP payload with random filler (random length if not given)."""
    if data_len is None:
        data_len = secrets.randbelow(MAX_RELAY_DATA + 1)
    if not 0 <= data_len <= MAX_RELAY_DATA:
        raise CellError(f"drop length out of range: {data_len}")
    return seal_relay(key, RelayCmd.DROP, 0, os.urandom(data_len))


# ------------------------------------------------- framing / lab isolation

def is_lab_address(host: str) -> bool:
    try:
        return ipaddress.ip_address(host) in LAB_NETWORK
    except ValueError:
        return False


def require_lab_address(host: str) -> str:
    if not is_lab_address(host):
        raise IsolationError(f"{host!r} is outside the 127.0.x.x lab range")
    return host


async def write_msg(writer: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
    data = json.dumps(obj, separators=(",", ":")).encode()
    if len(data) > MAX_MSG_LEN:
        raise ProtocolError("message too large")
    writer.write(struct.pack(">I", len(data)) + data)
    await writer.drain()


async def read_msg(reader: asyncio.StreamReader, timeout: float = 30.0) -> Optional[dict[str, Any]]:
    """Read one length-prefixed JSON object; None on clean EOF."""
    try:
        hdr = await asyncio.wait_for(reader.readexactly(4), timeout)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise ProtocolError("truncated header") from exc
    (length,) = struct.unpack(">I", hdr)
    if not 0 < length <= MAX_MSG_LEN:
        raise ProtocolError(f"bad message length {length}")
    try:
        body = await asyncio.wait_for(reader.readexactly(length), timeout)
    except asyncio.IncompleteReadError as exc:
        raise ProtocolError("truncated body") from exc
    try:
        obj = json.loads(body)
    except ValueError as exc:
        raise ProtocolError("invalid JSON") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("message must be a JSON object")
    return obj


async def rpc(host: str, port: int, msg: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    """One request/response exchange with a lab server."""
    require_lab_address(host)
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    try:
        await write_msg(writer, msg)
        resp = await read_msg(reader, timeout)
        if resp is None:
            raise ProtocolError("connection closed without response")
        return resp
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
