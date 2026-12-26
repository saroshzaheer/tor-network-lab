"""Phase 2 core tests: cells, ntor, onion layers, v3 addresses, descriptors, E2E, directory, HSDir."""

from __future__ import annotations

import asyncio
import hashlib
import os
import time

import pytest

from onionsim import cells, crypto, directory, hsdir
from onionsim.cells import CELL_LEN, PAYLOAD_LEN, Cell, CellCmd, CellError, RelayCmd
from onionsim.crypto import (
    AddressError,
    DescriptorError,
    E2EError,
    HandshakeError,
    HopCrypto,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


# ------------------------------------------------------------------ helpers

def build_circuit(n: int = 3) -> tuple[list[HopCrypto], list[HopCrypto]]:
    """Run n ntor handshakes; return (client layers, relay layers)."""
    client, relay = [], []
    for _ in range(n):
        node_id, onion_priv = os.urandom(20), X25519PrivateKey.generate()
        state, x = crypto.client_init(node_id, crypto.raw_public(onion_priv))
        reply, relay_keys = crypto.relay_respond(node_id, onion_priv, x)
        client.append(HopCrypto(crypto.client_finish(state, reply)))
        relay.append(HopCrypto(relay_keys))
    return client, relay


def forward(relays: list[HopCrypto], payload: bytes):
    """Pass a cell through relays; return (hop index, RelayPayload) of the recognizing hop."""
    for idx, layer in enumerate(relays):
        payload, cell = crypto.peel_layer(layer, payload)
        if cell is not None:
            return idx, cell
    return None


# -------------------------------------------------------------------- cells

@pytest.mark.parametrize("cmd", list(CellCmd))
@pytest.mark.parametrize("plen", [0, 1, 255, PAYLOAD_LEN])
def test_cell_always_512(cmd: CellCmd, plen: int) -> None:
    raw = Cell(0xDEADBEEF, cmd, os.urandom(plen)).pack()
    assert len(raw) == CELL_LEN
    cell = Cell.unpack(raw)
    assert (cell.circ_id, cell.cmd, len(cell.payload)) == (0xDEADBEEF, cmd, PAYLOAD_LEN)
    assert cell.pack() == raw


def test_cell_rejects_bad_input() -> None:
    with pytest.raises(CellError):
        Cell(1, CellCmd.RELAY, bytes(PAYLOAD_LEN + 1)).pack()
    with pytest.raises(CellError):
        Cell(1, 99, b"").pack()
    with pytest.raises(CellError):
        Cell.unpack(bytes(CELL_LEN - 1))
    with pytest.raises(CellError):
        Cell.unpack(bytes(CELL_LEN))  # cmd 0 invalid


def test_relay_payload_roundtrip_and_size() -> None:
    key = os.urandom(32)
    for rc in RelayCmd:
        for n in (0, 1, cells.MAX_RELAY_DATA):
            data = os.urandom(n)
            payload = cells.seal_relay(key, rc, 513, data)
            assert len(payload) == PAYLOAD_LEN
            parsed = cells.recognize(key, payload)
            assert parsed is not None
            assert (parsed.rel_cmd, parsed.stream_id, parsed.data) == (rc, 513, data)
    with pytest.raises(CellError):
        cells.pack_relay(RelayCmd.DATA, 1, bytes(cells.MAX_RELAY_DATA + 1))
    assert cells.recognize(os.urandom(32), payload) is None


def test_drop_cells_indistinguishable_size_and_valid() -> None:
    key = os.urandom(32)
    sizes = set()
    for n in (None, 0, cells.MAX_RELAY_DATA):
        p = cells.drop_payload(key, n)
        sizes.add(len(p))
        parsed = cells.recognize(key, p)
        assert parsed is not None and parsed.rel_cmd == RelayCmd.DROP
    assert sizes == {PAYLOAD_LEN}


# --------------------------------------------------------------------- ntor

def test_ntor_key_agreement() -> None:
    node_id, onion_priv = os.urandom(20), X25519PrivateKey.generate()
    state, x = crypto.client_init(node_id, crypto.raw_public(onion_priv))
    reply, relay_keys = crypto.relay_respond(node_id, onion_priv, x)
    assert len(reply) == 64
    assert crypto.client_finish(state, reply) == relay_keys
    k = relay_keys
    assert (len(k.kf), len(k.kb), len(k.ivf), len(k.ivb), len(k.df), len(k.db)) == (16, 16, 16, 16, 32, 32)


def test_ntor_wrong_key_aborts() -> None:
    node_id, onion_priv = os.urandom(20), X25519PrivateKey.generate()
    wrong_pub = crypto.raw_public(X25519PrivateKey.generate())
    state, x = crypto.client_init(node_id, wrong_pub)  # client believes a different onion key
    reply, _ = crypto.relay_respond(node_id, onion_priv, x)
    with pytest.raises(HandshakeError):
        crypto.client_finish(state, reply)


def test_ntor_wrong_node_id_and_tampered_auth_abort() -> None:
    node_id, onion_priv = os.urandom(20), X25519PrivateKey.generate()
    state, x = crypto.client_init(node_id, crypto.raw_public(onion_priv))
    reply, _ = crypto.relay_respond(os.urandom(20), onion_priv, x)
    with pytest.raises(HandshakeError):
        crypto.client_finish(state, reply)
    state, x = crypto.client_init(node_id, crypto.raw_public(onion_priv))
    reply, _ = crypto.relay_respond(node_id, onion_priv, x)
    bad = reply[:-1] + bytes([reply[-1] ^ 1])
    with pytest.raises(HandshakeError):
        crypto.client_finish(state, bad)
    with pytest.raises(HandshakeError):
        crypto.relay_respond(node_id, onion_priv, bytes(32))  # low-order point


# ------------------------------------------------------------ onion layers

def test_three_layer_peel_and_digest_match() -> None:
    client, relays = build_circuit(3)
    for i in range(5):  # running counters stay in sync across cells
        data = os.urandom(100 + i)
        wrapped = crypto.seal_and_wrap(client, RelayCmd.DATA, 7, data)
        assert len(wrapped) == PAYLOAD_LEN
        p1, c1 = crypto.peel_layer(relays[0], wrapped)
        p2, c2 = crypto.peel_layer(relays[1], p1)
        p3, c3 = crypto.peel_layer(relays[2], p2)
        assert c1 is None and c2 is None
        assert c3 is not None and c3.data == data and c3.stream_id == 7
        assert cells.verify_digest(relays[2].keys.df, p3)


def test_middle_hop_targeting() -> None:
    client, relays = build_circuit(3)
    wrapped = crypto.seal_and_wrap(client[:2], RelayCmd.EXTEND, 0, b"extend")
    hit = forward(relays, wrapped)
    assert hit is not None and hit[0] == 1 and hit[1].data == b"extend"


def test_backward_path() -> None:
    client, relays = build_circuit(3)
    payload = crypto.originate_backward(relays[2], RelayCmd.DATA, 9, b"response")
    payload = crypto.relay_backward(relays[1], payload)
    payload = crypto.relay_backward(relays[0], payload)
    idx, cell = crypto.unwrap_layers(client, payload)
    assert idx == 2 and cell.data == b"response"


@pytest.mark.parametrize("bit", [0, 3 * 8, 7 * 8 + 3, 100 * 8 + 5, PAYLOAD_LEN * 8 - 1])
def test_tamper_bit_flip_detected(bit: int) -> None:
    client, relays = build_circuit(3)
    wrapped = bytearray(crypto.seal_and_wrap(client, RelayCmd.DATA, 1, b"secret payload"))
    wrapped[bit // 8] ^= 1 << (bit % 8)
    assert forward(relays, bytes(wrapped)) is None


def test_tamper_does_not_desync_following_cells() -> None:
    client, relays = build_circuit(3)
    bad = bytearray(crypto.seal_and_wrap(client, RelayCmd.DATA, 1, b"x"))
    bad[50] ^= 0x80
    assert forward(relays, bytes(bad)) is None
    good = crypto.seal_and_wrap(client, RelayCmd.DATA, 1, b"next")
    hit = forward(relays, good)
    assert hit is not None and hit[1].data == b"next"


def test_ctr_replay_fails() -> None:
    client, relays = build_circuit(3)
    first = crypto.seal_and_wrap(client, RelayCmd.DATA, 1, b"once")
    assert forward(relays, first) is not None
    assert forward(relays, first) is None  # replay: counters advanced, digest invalid


def test_out_of_order_delivery_fails() -> None:
    client, relays = build_circuit(3)
    c1 = crypto.seal_and_wrap(client, RelayCmd.DATA, 1, b"one")
    c2 = crypto.seal_and_wrap(client, RelayCmd.DATA, 1, b"two")
    assert forward(relays, c2) is None
    assert forward(relays, c1) is None


def test_layer_rejects_wrong_size() -> None:
    client, relays = build_circuit(1)
    with pytest.raises(crypto.LayerError):
        crypto.wrap_layers(client, bytes(PAYLOAD_LEN - 1))
    with pytest.raises(crypto.LayerError):
        crypto.peel_layer(relays[0], bytes(10))


# -------------------------------------------------- v3 addresses/descriptors

def test_onion_address_roundtrip_and_validation() -> None:
    ident = crypto.generate_identity()
    pub = crypto.raw_public(ident)
    addr = crypto.onion_address(pub)
    assert len(addr) == 56 + len(".onion") and addr.endswith(".onion") and addr == addr.lower()
    assert crypto.parse_onion_address(addr) == pub
    assert crypto.parse_onion_address(addr.upper().replace(".ONION", ".onion")) == pub
    chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
    import base64
    assert base64.b32decode(addr[:-6].upper()) == pub + chk + b"\x03"
    label = addr[:-6]
    flipped = ("a" if label[10] != "a" else "b")
    for bad in (label[:10] + flipped + label[11:] + ".onion",  # corrupts pub/checksum
                label[:-1] + ".onion",                         # wrong length
                label,                                          # no suffix
                label[:-1] + ("b" if label[-1] != "b" else "c") + ".onion"):  # bad version
        assert not crypto.validate_onion_address(bad)
        with pytest.raises(AddressError):
            crypto.parse_onion_address(bad)


def test_hsdir_lookup_key_derivation() -> None:
    pub = crypto.raw_public(crypto.generate_identity())
    period = crypto.time_period(1_700_000_000)
    assert crypto.hsdir_lookup_key(pub, period) == hashlib.sha3_256(pub + period.to_bytes(8, "big")).digest()
    assert crypto.hsdir_lookup_key(pub, period) != crypto.hsdir_lookup_key(pub, period + 1)


def test_descriptor_sign_verify_decrypt() -> None:
    ident = crypto.generate_identity()
    pub = crypto.raw_public(ident)
    addr = crypto.onion_address(pub)
    body = {"intro_points": [{"address": "127.0.1.3", "port": 8003, "node_id": "ab" * 20}]}
    env = crypto.sign_descriptor(ident, body, crypto.time_period(), revision=4)
    assert crypto.verify_descriptor(env) == pub
    assert crypto.decrypt_descriptor(env, addr) == body
    assert b"127.0.1.3" not in bytes.fromhex(env["ct"])

    # wrong address, tampered ciphertext/period/revision, forged signer
    other = crypto.onion_address(crypto.raw_public(crypto.generate_identity()))
    with pytest.raises(DescriptorError):
        crypto.decrypt_descriptor(env, other)
    for field, value in (("ct", env["ct"][:-2] + ("00" if env["ct"][-2:] != "00" else "01")),
                         ("period", env["period"] + 1), ("revision", 5)):
        with pytest.raises(DescriptorError):
            crypto.verify_descriptor({**env, field: value})
    forger = crypto.generate_identity()
    forged = crypto.sign_descriptor(forger, body, env["period"])
    with pytest.raises(DescriptorError):
        crypto.verify_descriptor({**forged, "pub": env["pub"]})
    with pytest.raises(DescriptorError):
        crypto.verify_descriptor({**env, "sig": "00" * 64})
    with pytest.raises(DescriptorError):
        crypto.verify_descriptor({**env, "nonce": "zz"})


# ----------------------------------------------------------------- E2E

def test_e2e_session() -> None:
    ident = crypto.generate_identity()
    pub = crypto.raw_public(ident)
    cpriv, cpub = crypto.e2e_client_init()
    reply, service = crypto.e2e_service_respond(ident, cpub)
    client = crypto.e2e_client_finish(cpriv, reply, pub)

    msg = os.urandom(crypto.E2E_MAX_PLAINTEXT)
    ct = client.encrypt(msg)
    assert len(ct) == cells.MAX_RELAY_DATA  # 482 + 16
    assert service.decrypt(ct) == msg
    assert client.decrypt(service.encrypt(b"pong")) == b"pong"
    with pytest.raises(E2EError):
        client.encrypt(bytes(crypto.E2E_MAX_PLAINTEXT + 1))

    ct = client.encrypt(b"hello")
    with pytest.raises(E2EError):  # bit flip
        service.decrypt(ct[:-1] + bytes([ct[-1] ^ 1]))
    assert service.decrypt(ct) == b"hello"
    with pytest.raises(E2EError):  # replay
        service.decrypt(ct)

    chunks = client.encrypt_chunks(os.urandom(1000))
    assert len(chunks) == 3 and all(len(c) <= cells.MAX_RELAY_DATA for c in chunks)


def test_e2e_rejects_impostor_service() -> None:
    real = crypto.generate_identity()
    cpriv, cpub = crypto.e2e_client_init()
    reply, _ = crypto.e2e_service_respond(crypto.generate_identity(), cpub)
    with pytest.raises(E2EError):
        crypto.e2e_client_finish(cpriv, reply, crypto.raw_public(real))


# ------------------------------------------------- directory + HSDir servers

def _register_msg(nick: str, address: str = "127.0.1.1", port: int = 8001, flags=("Guard",),
                  published: float | None = None):
    ident = crypto.generate_identity()
    desc = directory.RelayDescriptor(
        nick, address, port, crypto.raw_public(ident),
        crypto.raw_public(X25519PrivateKey.generate()), tuple(flags), 1000,
        int(time.time() if published is None else published))
    return desc, desc.sign(ident)


def test_directory_register_and_signed_consensus() -> None:
    async def scenario() -> None:
        auth = directory.DirectoryAuthority(crypto.generate_identity(), "127.0.0.1", 0)
        await auth.start()
        try:
            port = auth.bound_port
            descs = []
            for i in range(3):
                d, msg = _register_msg(f"R{i + 1}", f"127.0.1.{i + 1}", 8001 + i)
                descs.append(d)
                assert (await cells.rpc("127.0.0.1", port, msg))["ok"]
            resp = await cells.rpc("127.0.0.1", port, {"op": "GET_CONSENSUS"})
            body = directory.verify_consensus(resp["consensus"], auth.authority_pub)
            assert [r["nickname"] for r in body["relays"]] == ["R1", "R2", "R3"]
            assert body["relays"][0]["node_id"] == descs[0].node_id.hex()

            with pytest.raises(directory.ConsensusError):  # wrong pinned key
                directory.verify_consensus(resp["consensus"], crypto.raw_public(crypto.generate_identity()))
            forged = {**resp["consensus"], "consensus": {**body, "relays": body["relays"][:1]}}
            with pytest.raises(directory.ConsensusError):
                directory.verify_consensus(forged, auth.authority_pub)

            _, outside = _register_msg("Evil", address="8.8.8.8")
            assert not (await cells.rpc("127.0.0.1", port, outside))["ok"]
            _, stale = _register_msg("Old", published=time.time() - 10**5)
            assert not (await cells.rpc("127.0.0.1", port, stale))["ok"]
            _, msg = _register_msg("R1")  # nickname owned by a different identity
            assert not (await cells.rpc("127.0.0.1", port, msg))["ok"]
            _, good = _register_msg("R9")  # body altered after signing
            good["descriptor"]["port"] = 9999
            assert not (await cells.rpc("127.0.0.1", port, good))["ok"]
        finally:
            await auth.stop()

    asyncio.run(scenario())


def test_hsdir_publish_get() -> None:
    async def scenario() -> None:
        store = hsdir.HSDirStore("127.0.0.1", 0)
        await store.start()
        try:
            port = store.bound_port
            ident = crypto.generate_identity()
            pub = crypto.raw_public(ident)
            addr = crypto.onion_address(pub)
            period = crypto.time_period()
            body = {"intro_points": [{"address": "127.0.1.2", "port": 8002}]}
            env = crypto.sign_descriptor(ident, body, period, revision=1)
            key = crypto.hsdir_lookup_key(pub, period).hex()

            assert (await cells.rpc("127.0.0.1", port, {"op": "PUBLISH", "descriptor": env}))["key"] == key
            got = await cells.rpc("127.0.0.1", port, {"op": "GET", "key": key})
            assert got["ok"] and crypto.decrypt_descriptor(got["descriptor"], addr) == body

            assert not (await cells.rpc("127.0.0.1", port, {"op": "PUBLISH", "descriptor": env}))["ok"]  # stale rev
            env2 = crypto.sign_descriptor(ident, body, period, revision=2)
            assert (await cells.rpc("127.0.0.1", port, {"op": "PUBLISH", "descriptor": env2}))["ok"]

            bad = {**env2, "ct": env2["ct"][:-2] + ("00" if env2["ct"][-2:] != "00" else "01"), "revision": 3}
            assert not (await cells.rpc("127.0.0.1", port, {"op": "PUBLISH", "descriptor": bad}))["ok"]
            old = crypto.sign_descriptor(ident, body, period - 5, revision=9)
            assert not (await cells.rpc("127.0.0.1", port, {"op": "PUBLISH", "descriptor": old}))["ok"]

            miss = await cells.rpc("127.0.0.1", port, {"op": "GET", "key": "00" * 32})
            assert not miss["ok"] and miss["error"] == "NOT_FOUND"
            assert not (await cells.rpc("127.0.0.1", port, {"op": "GET", "key": "xyz"}))["ok"]
        finally:
            await store.stop()

    asyncio.run(scenario())


def test_servers_refuse_non_lab_bind() -> None:
    with pytest.raises(cells.IsolationError):
        directory.DirectoryAuthority(crypto.generate_identity(), "0.0.0.0", 0)
    with pytest.raises(cells.IsolationError):
        hsdir.HSDirStore("192.168.1.5", 0)
