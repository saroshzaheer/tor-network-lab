"""War Room backends: guard Monte Carlo, website fingerprinting, PoW, opsec, lab API dispatch."""
from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "dashboard"))

np = pytest.importorskip("numpy")

from attacker import fingerprint, guardsim  # noqa: E402
from onionsim import opsec, pow as powmod  # noqa: E402


# ------------------------------------------------------------------ guard Monte Carlo
def test_sticky_guard_beats_random_guards() -> None:
    d = guardsim.run(users=3000, days=365, seed=3)
    h = d["headline"]
    assert h["random_deanonymised"] > 0.9
    assert h["sticky1_deanonymised"] < 0.35
    assert h["random_deanonymised"] > 3 * h["sticky1_deanonymised"]
    assert len(d["days"]) == len(d["curves"]["random"]["deanonymised"])


def test_guard_curves_monotonic() -> None:
    d = guardsim.run(users=2000, days=200, seed=5)
    for c in d["curves"].values():
        ys = c["deanonymised"]
        assert all(b >= a - 1e-9 for a, b in zip(ys, ys[1:]))


# ------------------------------------------------------------------ website fingerprinting
def test_wf_undefended_is_accurate_and_heavy_defence_costs_more() -> None:
    d = fingerprint.sweep(per_class=14, seed=2, names=["none", "pad-25", "tamaraw-max"], repeats=3)
    r = {x["defence"]: x for x in d["results"]}
    assert r["none"]["accuracy"] > 0.9
    assert r["pad-25"]["accuracy"] > 0.85          # cheap padding does not help
    assert r["tamaraw-max"]["accuracy"] < r["none"]["accuracy"] - 0.3
    assert r["tamaraw-max"]["bandwidth_overhead"] > r["pad-25"]["bandwidth_overhead"]


def test_wf_rejects_bad_sizes() -> None:
    with pytest.raises(ValueError):
        fingerprint.sweep(per_class=1)


# ------------------------------------------------------------------ proof of work
def test_pow_roundtrip() -> None:
    ch = b"\x01" * 16
    nonce, hashes = powmod.solve(ch, 12)
    assert powmod.verify(ch, nonce, 12) and hashes >= 1
    assert not powmod.verify(ch, nonce + 1, 24)


def test_pow_flood_protects_legit_users() -> None:
    d = powmod.compare(seed=1)
    off, on = d["off"]["summary"], d["on"]["summary"]
    assert off["legit_success_during_attack"] < 0.2
    assert on["legit_success_during_attack"] > 0.9
    assert on["max_difficulty_bits"] > 0


# ------------------------------------------------------------------ opsec
def test_opsec_flags_http_credentials_but_not_https() -> None:
    bad = opsec.inspect_request("POST", "http://127.0.2.1:9001/login", {}, b"user=a&password=b")
    assert any(f.code == "CRED_OVER_HTTP" and f.level == "critical" for f in bad)
    with pytest.raises(opsec.OpsecViolation):
        opsec.enforce("block", bad)
    opsec.enforce("warn", bad)
    ok = opsec.inspect_request("POST", "https://127.0.2.1:9443/login", {}, b"user=a&password=b")
    assert not [f for f in ok if f.level == "critical"]


def test_uniform_headers_collapse_fingerprints() -> None:
    rng = random.Random(1)
    raw = opsec.anonymity_report(opsec.browser_population(40, rng, False))
    uni = opsec.anonymity_report(opsec.browser_population(40, rng, True))
    assert raw["unique_fingerprints"] > 30
    assert uni["unique_fingerprints"] == 1 and uni["median_anonymity_set"] == 40


# ------------------------------------------------------------------ lab API
def test_labapi_dispatch_and_validation() -> None:
    import labapi

    assert labapi.dispatch("opsec", {"method": "POST", "url": "http://x/login", "body": "password=1"})["verdict"] == "BLOCK"
    assert labapi.dispatch("guard", {"users": 600, "days": 60})["headline"]
    with pytest.raises(KeyError):
        labapi.dispatch("nope", {})
    with pytest.raises(ValueError):
        labapi.dispatch("guard", {"users": 10**9})
    with pytest.raises(ValueError):
        labapi.dispatch("guard", [1, 2])


def test_labapi_model_fallbacks_without_network(monkeypatch: pytest.MonkeyPatch) -> None:
    import labapi

    monkeypatch.setattr(labapi, "network_up", lambda: False)
    h = labapi.dispatch("human", {})
    assert h["source"] == "model" and h["http"]["exit_saw"]["password"] == "lab-secret" and h["https"]["exit_saw"] is None
    assert labapi.dispatch("leak", {})["source"] == "model"
    assert labapi.dispatch("badexit", {})["source"] in ("model", "saved")


def test_peel_api_supports_3_to_6_hops() -> None:
    import app

    for n in (3, 4, 5, 6):
        d = app.api_peel("hello", n)
        assert d["hops"] == n and len(d["peel"]) == n and d["peel"][-1]["digest_ok"] and d["recovered"] == "hello"
        assert len(d["wrap"]) == n + 1 and len(set(d["path"])) == n + 2
    assert 3 <= app.api_peel("x", "random")["hops"] <= 6
    for bad in (2, 7, True, "x"):
        with pytest.raises(ValueError):
            app.api_peel("x", bad)
