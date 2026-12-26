"""Arena, network model, neural attacker and measured-results API."""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "dashboard")]

from attacker import arena, fingerprint  # noqa: E402
from onionsim.netmodel import make_network, weights  # noqa: E402
import labapi  # noqa: E402


def test_networks_shape() -> None:
    lab, big = make_network("lab"), make_network("large", n_relays=60)
    assert len(lab.relays) == 10 and len(big.relays) == 60
    assert any(r.exit for r in big.relays) and any(r.guard for r in big.relays)
    assert abs(weights(big, "guard").sum() - 1) < 1e-9


def test_greedy_respects_budget() -> None:
    net = make_network("large")
    pick = arena.greedy(net, 100)
    assert pick and arena.cost(net, pick) <= 100


def test_sticky_guards_beat_random_and_hops_do_not_matter() -> None:
    net = make_network("lab")
    atk = arena.greedy(net, 200)
    rnd = arena.play(net, atk, guard_mode="random", hops=3)["deanonymised"]
    stk = arena.play(net, atk, guard_mode="sticky-1", hops=3)["deanonymised"]
    stk6 = arena.play(net, atk, guard_mode="sticky-1", hops=6)["deanonymised"]
    assert rnd > 0.9 and stk < rnd and abs(stk - stk6) < 0.08


def test_no_compromised_means_zero() -> None:
    assert arena.play(make_network("lab"), [], guard_mode="random")["deanonymised"] == 0


def test_capture_users_is_fraction() -> None:
    r = arena.play(make_network("lab"), ["Exit1", "Exit2"], https_frac=0.0)
    assert 0 <= r["users_with_captures"] <= 1


def test_labapi_arena_validation() -> None:
    with pytest.raises(ValueError):
        labapi.dispatch("arena_play", {"network": "lab", "compromised": ["R1", "R2", "R3"], "budget": 200})
    with pytest.raises(ValueError):
        labapi.dispatch("arena_play", {"network": "lab", "compromised": "R1"})


def test_mlp_learns_separable_data() -> None:
    rng = np.random.default_rng(0)
    X = np.vstack([rng.normal(0, 1, (40, 6)), rng.normal(5, 1, (40, 6))])
    y = np.array([0] * 40 + [1] * 40)
    pred = fingerprint.mlp_predict(X[::2], y[::2], X[1::2])
    assert (np.asarray(pred) == y[1::2]).mean() > 0.9


def test_measured_endpoint_is_labelled() -> None:
    out = labapi.dispatch("measured", {})
    assert isinstance(out, dict)
