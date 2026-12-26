"""Proof-of-work on INTRODUCE1: wire format, verification, effort-ordered queue, adaptive effort."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from onionsim import pow as powmod  # noqa: E402
from onionsim.onion_service import IntroPoint, OnionService, PowConfig  # noqa: E402


def test_attach_split_verify_roundtrip() -> None:
    seed, sealed = os.urandom(16), os.urandom(200)
    body, hashes = powmod.attach(seed, 10, sealed)
    assert hashes >= 1 and body.endswith(sealed)
    assert powmod.effort_of(seed, body) == (10, sealed, False)


def test_proof_is_bound_to_seed_and_blob() -> None:
    seed, sealed = os.urandom(16), os.urandom(200)
    body, _ = powmod.attach(seed, 12, sealed)
    tampered = body[:-1] + bytes([body[-1] ^ 1])
    assert powmod.effort_of(seed, tampered)[0] == 0 and powmod.effort_of(seed, tampered)[2]
    assert powmod.effort_of(os.urandom(16), body)[0] == 0


def test_no_trailer_means_zero_effort() -> None:
    sealed = os.urandom(150)
    assert powmod.effort_of(os.urandom(16), sealed) == (0, sealed, False)


def test_powconfig_clamps(tmp_path: Path) -> None:
    f = tmp_path / "pow.cfg"
    f.write_text(json.dumps({"effort": 99, "workers": 0, "queue": -3, "adaptive": False}))
    c = PowConfig.load(f)
    assert (c.effort, c.workers, c.queue, c.adaptive) == (22, 1, 1, False)
    f.write_text("{broken")
    assert PowConfig.load(f).effort == 0


def _service() -> tuple[OnionService, IntroPoint]:
    svc = OnionService(Ed25519PrivateKey.generate().public_key().public_bytes_raw(), Ed25519PrivateKey.generate())
    ip = IntroPoint(relay=None, auth=Ed25519PrivateKey.generate(), circ=None)  # type: ignore[arg-type]
    return svc, ip


def test_queue_orders_by_effort_and_sheds_lowest() -> None:
    svc, ip = _service()
    svc.pow = PowConfig(effort=8, queue=3)
    for _ in range(3):
        svc._enqueue(ip, ip.auth_pub + os.urandom(180))              # spam, no proof
    body, _ = powmod.attach(svc._pow_seed, 9, os.urandom(180))
    svc._enqueue(ip, ip.auth_pub + body)                             # a user with a valid proof
    svc._enqueue(ip, os.urandom(32) + os.urandom(180))               # wrong auth key
    assert svc.stats.dropped == 1 and svc.stats.bad_auth == 1 and len(svc._queue) == 3
    assert -svc._queue[0][0] == 9


def test_pow_off_is_fifo_and_ignores_proofs() -> None:
    svc, ip = _service()
    svc.pow = PowConfig(effort=0, queue=10)
    body, _ = powmod.attach(svc._pow_seed, 9, os.urandom(180))
    svc._enqueue(ip, ip.auth_pub + os.urandom(180))
    svc._enqueue(ip, ip.auth_pub + body)
    assert all(e[0] == 0 for e in svc._queue)


def test_adaptive_effort_rises_under_pressure_and_falls_when_calm() -> None:
    svc, _ = _service()
    svc.pow = PowConfig(effort=10, queue=4, adaptive=True, max_effort=12)
    svc.effort_now = 10
    for k in range(9):
        svc.stats.dropped_worthy += 5
        svc._adapt()
    assert svc.effort_now == 12                                     # capped at max_effort
    for _ in range(25):
        svc._adapt()
    assert svc.effort_now == 10                                     # back to the base effort, never below


def test_free_spam_alone_does_not_raise_the_price() -> None:
    svc, ip = _service()
    svc.pow = PowConfig(effort=10, queue=4, adaptive=True)
    svc.effort_now = 10
    for _ in range(12):
        for _ in range(6):
            svc._enqueue(ip, ip.auth_pub + os.urandom(180))
        svc._adapt()
    assert svc.stats.dropped > 0 and svc.effort_now == 10
