"""OnionSim crypto: simplified ntor, AES-128-CTR onion layers, v3 .onion addresses,
descriptor signing/encryption, HSDir lookup keys, and the onion-service E2E session.

Teaching model only. No key blinding: the HSDir lookup key is SHA3-256(pub | period)
and the descriptor body is encrypted under a key derived from the public key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import struct
import time
from dataclasses import dataclass
from typing import Any, Optional, Sequence

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .cells import (
    MAX_RELAY_DATA,
    PAYLOAD_LEN,
    RelayPayload,
    recognize,
    seal_relay,
)


class CryptoError(Exception):
    """Base class for crypto failures."""


class HandshakeError(CryptoError):
    """ntor handshake failed (bad point or AUTH mismatch)."""


class LayerError(CryptoError):
    """Onion layer processing failed."""


class AddressError(CryptoError):
    """Invalid v3 .onion address."""


class DescriptorError(CryptoError):
    """Invalid, forged, or undecryptable descriptor."""


class E2EError(CryptoError):
    """End-to-end session failure."""


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def raw_public(key: "Ed25519PrivateKey | X25519PrivateKey") -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


# ------------------------------------------------------------ ntor handshake

PROTOID = b"onionsim-ntor-1"
_T_KEY = PROTOID + b":key_extract"
_T_VERIFY = PROTOID + b":verify"
_T_MAC = PROTOID + b":mac"
_M_EXPAND = PROTOID + b":key_expand"
_KEY_MATERIAL_LEN = 16 + 16 + 16 + 16 + 32 + 32


@dataclass(frozen=True, slots=True)
class HopKeys:
    kf: bytes   # AES-128 key, forward
    kb: bytes   # AES-128 key, backward
    ivf: bytes  # CTR initial counter block, forward
    ivb: bytes  # CTR initial counter block, backward
    df: bytes   # forward digest key
    db: bytes   # backward digest key


@dataclass(slots=True)
class NtorClientState:
    node_id: bytes
    onion_key: bytes
    x_priv: X25519PrivateKey
    x_pub: bytes


def _dh(priv: X25519PrivateKey, pub: bytes) -> bytes:
    try:
        return priv.exchange(X25519PublicKey.from_public_bytes(pub))
    except ValueError as exc:
        raise HandshakeError("invalid or low-order X25519 point") from exc


def _finalize(secret_input: bytes, node_id: bytes, b: bytes, x: bytes, y: bytes) -> tuple[HopKeys, bytes]:
    verify = hmac.new(_T_VERIFY, secret_input, hashlib.sha256).digest()
    auth = hmac.new(_T_MAC, verify + node_id + b + y + x + PROTOID + b"Server",
                    hashlib.sha256).digest()
    km = HKDF(algorithm=hashes.SHA256(), length=_KEY_MATERIAL_LEN,
              salt=_T_KEY, info=_M_EXPAND).derive(secret_input)
    keys = HopKeys(km[0:16], km[16:32], km[32:48], km[48:64], km[64:96], km[96:128])
    return keys, auth


def client_init(node_id: bytes, onion_key: bytes) -> tuple[NtorClientState, bytes]:
    """Start a handshake with a relay; returns (state, X) where X is sent in CREATE."""
    x_priv = X25519PrivateKey.generate()
    x_pub = raw_public(x_priv)
    return NtorClientState(node_id, onion_key, x_priv, x_pub), x_pub


def relay_respond(node_id: bytes, onion_priv: X25519PrivateKey, client_x: bytes) -> tuple[bytes, HopKeys]:
    """Relay side: returns (Y || AUTH, keys) for the CREATED cell."""
    y_priv = X25519PrivateKey.generate()
    y_pub = raw_public(y_priv)
    b_pub = raw_public(onion_priv)
    secret_input = (_dh(y_priv, client_x) + _dh(onion_priv, client_x)
                    + node_id + b_pub + client_x + y_pub + PROTOID)
    keys, auth = _finalize(secret_input, node_id, b_pub, client_x, y_pub)
    return y_pub + auth, keys


def client_finish(state: NtorClientState, reply: bytes) -> HopKeys:
    """Client side: verify AUTH and derive keys; raises HandshakeError on mismatch."""
    if len(reply) != 64:
        raise HandshakeError("CREATED reply must be 64 bytes")
    y_pub, auth = reply[:32], reply[32:]
    secret_input = (_dh(state.x_priv, y_pub) + _dh(state.x_priv, state.onion_key)
                    + state.node_id + state.onion_key + state.x_pub + y_pub + PROTOID)
    keys, expected = _finalize(secret_input, state.node_id, state.onion_key, state.x_pub, y_pub)
    if not hmac.compare_digest(auth, expected):
        raise HandshakeError("AUTH verification failed")
    return keys


# -------------------------------------------------------------- onion layers

class HopCrypto:
    """Per-hop stateful AES-128-CTR streams (running counters per direction).

    Client and relay each build their own instance from the same HopKeys.
    """

    def __init__(self, keys: HopKeys) -> None:
        self.keys = keys
        self._fwd = Cipher(algorithms.AES(keys.kf), modes.CTR(keys.ivf)).encryptor()
        self._bwd = Cipher(algorithms.AES(keys.kb), modes.CTR(keys.ivb)).encryptor()

    def fwd(self, data: bytes) -> bytes:
        return self._fwd.update(data)

    def bwd(self, data: bytes) -> bytes:
        return self._bwd.update(data)


def _check_payload(payload: bytes) -> None:
    if len(payload) != PAYLOAD_LEN:
        raise LayerError(f"payload must be {PAYLOAD_LEN}B, got {len(payload)}B")


def wrap_layers(layers: Sequence[HopCrypto], payload: bytes) -> bytes:
    """Client: apply forward layers; layers[0] is the guard, layers[-1] the target hop.

    `payload` must already carry a digest sealed with layers[-1].keys.df.
    """
    if not layers:
        raise LayerError("no layers")
    _check_payload(payload)
    for layer in reversed(layers):
        payload = layer.fwd(payload)
    return payload


def seal_and_wrap(layers: Sequence[HopCrypto], rel_cmd: int, stream_id: int,
                  data: bytes = b"") -> bytes:
    """Seal a relay payload for the last layer and wrap it through all layers."""
    if not layers:
        raise LayerError("no layers")
    return wrap_layers(layers, seal_relay(layers[-1].keys.df, rel_cmd, stream_id, data))


def peel_layer(layer: HopCrypto, payload: bytes) -> tuple[bytes, Optional[RelayPayload]]:
    """Relay: strip one forward layer. Returns (inner payload, parsed cell if the
    digest matched this hop else None). Always advances the running counter."""
    _check_payload(payload)
    inner = layer.fwd(payload)
    return inner, recognize(layer.keys.df, inner)


def originate_backward(layer: HopCrypto, rel_cmd: int, stream_id: int, data: bytes = b"") -> bytes:
    """Relay: create a backward cell, sealed with Db and encrypted with its own layer."""
    return layer.bwd(seal_relay(layer.keys.db, rel_cmd, stream_id, data))


def relay_backward(layer: HopCrypto, payload: bytes) -> bytes:
    """Relay: add its backward layer to a cell travelling toward the client."""
    _check_payload(payload)
    return layer.bwd(payload)


def unwrap_layers(layers: Sequence[HopCrypto], payload: bytes) -> tuple[int, RelayPayload]:
    """Client: strip backward layers hop by hop; returns (origin hop index, cell)."""
    _check_payload(payload)
    for idx, layer in enumerate(layers):
        payload = layer.bwd(payload)
        cell = recognize(layer.keys.db, payload)
        if cell is not None:
            return idx, cell
    raise LayerError("backward cell not recognized by any hop")


# ------------------------------------------------------- v3 onion addresses

ONION_VERSION = 3
_CHECKSUM_PREFIX = b".onion checksum"


def generate_identity() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _checksum(pub: bytes) -> bytes:
    return hashlib.sha3_256(_CHECKSUM_PREFIX + pub + bytes([ONION_VERSION])).digest()[:2]


def onion_address(pub: bytes) -> str:
    """base32(pub || checksum || version) + '.onion' (56 chars + suffix)."""
    if len(pub) != 32:
        raise AddressError("Ed25519 public key must be 32 bytes")
    blob = pub + _checksum(pub) + bytes([ONION_VERSION])
    return base64.b32encode(blob).decode().lower() + ".onion"


def parse_onion_address(addr: str) -> bytes:
    """Validate a v3 address and return the 32-byte public key."""
    if not isinstance(addr, str) or not addr.lower().endswith(".onion"):
        raise AddressError("missing .onion suffix")
    label = addr[:-6].lower()
    if len(label) != 56:
        raise AddressError("v3 label must be 56 characters")
    try:
        blob = base64.b32decode(label.upper())
    except (binascii.Error, ValueError) as exc:
        raise AddressError("invalid base32") from exc
    pub, chk, ver = blob[:32], blob[32:34], blob[34]
    if ver != ONION_VERSION:
        raise AddressError(f"unsupported version {ver}")
    if not hmac.compare_digest(chk, _checksum(pub)):
        raise AddressError("checksum mismatch")
    return pub


def validate_onion_address(addr: str) -> bool:
    try:
        parse_onion_address(addr)
    except AddressError:
        return False
    return True


# ------------------------------------------------- descriptors / HSDir keys

TIME_PERIOD_SECONDS = 86400
_DESC_MAGIC = b"onionsim-desc-v3"


def time_period(now: Optional[float] = None) -> int:
    return int((time.time() if now is None else now) // TIME_PERIOD_SECONDS)


def hsdir_lookup_key(pub: bytes, period: int) -> bytes:
    """SHA3-256(pub | time_period) with the period as 8-byte big-endian."""
    return hashlib.sha3_256(pub + struct.pack(">Q", period)).digest()


def _desc_key(pub: bytes, period: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=struct.pack(">Q", period), info=b"onionsim-desc-enc").derive(pub)


def _desc_aad(pub: bytes, period: int, revision: int) -> bytes:
    return pub + struct.pack(">QQ", period, revision)


def sign_descriptor(identity: Ed25519PrivateKey, body: dict[str, Any], period: int,
                    revision: int = 1) -> dict[str, Any]:
    """Encrypt `body` (AES-256-GCM) and sign the envelope with the identity key."""
    if not (0 <= period < 2**63 and 0 <= revision < 2**63):
        raise DescriptorError("period/revision out of range")
    pub = raw_public(identity)
    aad = _desc_aad(pub, period, revision)
    nonce = os.urandom(12)
    ct = AESGCM(_desc_key(pub, period)).encrypt(nonce, canonical_json(body), aad)
    sig = identity.sign(_DESC_MAGIC + aad + nonce + ct)
    return {"version": ONION_VERSION, "pub": pub.hex(), "period": period,
            "revision": revision, "nonce": nonce.hex(), "ct": ct.hex(), "sig": sig.hex()}


def _hex_field(env: dict[str, Any], name: str, length: Optional[int] = None,
               max_len: int = 16384) -> bytes:
    val = env.get(name)
    if not isinstance(val, str):
        raise DescriptorError(f"missing field {name}")
    try:
        raw = bytes.fromhex(val)
    except ValueError as exc:
        raise DescriptorError(f"bad hex in {name}") from exc
    if (length is not None and len(raw) != length) or len(raw) > max_len:
        raise DescriptorError(f"bad length for {name}")
    return raw


def _int_field(env: dict[str, Any], name: str) -> int:
    val = env.get(name)
    if not isinstance(val, int) or isinstance(val, bool) or not 0 <= val < 2**63:
        raise DescriptorError(f"bad integer field {name}")
    return val


def verify_descriptor(env: dict[str, Any]) -> bytes:
    """Check structure and Ed25519 signature; returns the signer's public key."""
    if not isinstance(env, dict) or env.get("version") != ONION_VERSION:
        raise DescriptorError("unsupported descriptor version")
    pub = _hex_field(env, "pub", 32)
    period = _int_field(env, "period")
    revision = _int_field(env, "revision")
    nonce = _hex_field(env, "nonce", 12)
    ct = _hex_field(env, "ct")
    sig = _hex_field(env, "sig", 64)
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(
            sig, _DESC_MAGIC + _desc_aad(pub, period, revision) + nonce + ct)
    except InvalidSignature as exc:
        raise DescriptorError("bad descriptor signature") from exc
    return pub


def decrypt_descriptor(env: dict[str, Any], onion_addr: str) -> dict[str, Any]:
    """Client: verify signature, bind to the requested address, then decrypt."""
    expected = parse_onion_address(onion_addr)
    pub = verify_descriptor(env)
    if not hmac.compare_digest(pub, expected):
        raise DescriptorError("descriptor key does not match onion address")
    period, revision = _int_field(env, "period"), _int_field(env, "revision")
    try:
        pt = AESGCM(_desc_key(pub, period)).decrypt(
            _hex_field(env, "nonce", 12), _hex_field(env, "ct"), _desc_aad(pub, period, revision))
        body = json.loads(pt)
    except (InvalidTag, ValueError) as exc:
        raise DescriptorError("descriptor decryption failed") from exc
    if not isinstance(body, dict):
        raise DescriptorError("descriptor body must be an object")
    return body


# ----------------------------------------------- onion-service E2E session

E2E_MAX_PLAINTEXT = MAX_RELAY_DATA - 16  # 482
_E2E_AUTH = b"onionsim-e2e-auth"
_E2E_SALT = b"onionsim-e2e-v1"
_DIR_C2S = b"\x00\x00\x00\x01"
_DIR_S2C = b"\x00\x00\x00\x02"


class E2ESession:
    """AES-256-GCM with nonce = direction(4B) || counter(8B). Strictly in-order."""

    def __init__(self, send_key: bytes, recv_key: bytes, send_dir: bytes, recv_dir: bytes) -> None:
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._send_dir, self._recv_dir = send_dir, recv_dir
        self._send_ctr = 0
        self._recv_ctr = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        if len(plaintext) > E2E_MAX_PLAINTEXT:
            raise E2EError(f"plaintext exceeds {E2E_MAX_PLAINTEXT}B")
        ctr = struct.pack(">Q", self._send_ctr)
        ct = self._send.encrypt(self._send_dir + ctr, plaintext, _E2E_SALT)
        self._send_ctr += 1
        return ct

    def decrypt(self, ciphertext: bytes) -> bytes:
        if not 16 <= len(ciphertext) <= MAX_RELAY_DATA:
            raise E2EError("bad ciphertext length")
        ctr = struct.pack(">Q", self._recv_ctr)
        try:
            pt = self._recv.decrypt(self._recv_dir + ctr, ciphertext, _E2E_SALT)
        except InvalidTag as exc:
            raise E2EError("GCM authentication failed") from exc
        self._recv_ctr += 1
        return pt

    def encrypt_chunks(self, data: bytes) -> list[bytes]:
        """Split `data` into <=482B plaintext chunks, each sealed as one DATA payload."""
        return [self.encrypt(data[i:i + E2E_MAX_PLAINTEXT])
                for i in range(0, len(data), E2E_MAX_PLAINTEXT)]


def _e2e_session(shared: bytes, c_pub: bytes, s_pub: bytes, is_client: bool) -> E2ESession:
    km = HKDF(algorithm=hashes.SHA256(), length=64, salt=_E2E_SALT,
              info=c_pub + s_pub).derive(shared)
    c2s, s2c = km[:32], km[32:]
    if is_client:
        return E2ESession(c2s, s2c, _DIR_C2S, _DIR_S2C)
    return E2ESession(s2c, c2s, _DIR_S2C, _DIR_C2S)


def _e2e_dh(priv: X25519PrivateKey, pub: bytes) -> bytes:
    try:
        return priv.exchange(X25519PublicKey.from_public_bytes(pub))
    except ValueError as exc:
        raise E2EError("invalid or low-order X25519 point") from exc


def e2e_client_init() -> tuple[X25519PrivateKey, bytes]:
    priv = X25519PrivateKey.generate()
    return priv, raw_public(priv)


def e2e_service_respond(identity: Ed25519PrivateKey, client_pub: bytes) -> tuple[bytes, E2ESession]:
    """Service: returns (S_pub || Ed25519 signature, session) for RENDEZVOUS1."""
    priv = X25519PrivateKey.generate()
    s_pub = raw_public(priv)
    session = _e2e_session(_e2e_dh(priv, client_pub), client_pub, s_pub, is_client=False)
    sig = identity.sign(_E2E_AUTH + client_pub + s_pub)
    return s_pub + sig, session


def e2e_client_finish(priv: X25519PrivateKey, reply: bytes, service_identity_pub: bytes) -> E2ESession:
    """Client: authenticate the service against its .onion key, then derive the session."""
    if len(reply) != 96:
        raise E2EError("RENDEZVOUS reply must be 96 bytes")
    c_pub, s_pub, sig = raw_public(priv), reply[:32], reply[32:]
    try:
        Ed25519PublicKey.from_public_bytes(service_identity_pub).verify(
            sig, _E2E_AUTH + c_pub + s_pub)
    except (InvalidSignature, ValueError) as exc:
        raise E2EError("service authentication failed") from exc
    return _e2e_session(_e2e_dh(priv, s_pub), c_pub, s_pub, is_client=True)
