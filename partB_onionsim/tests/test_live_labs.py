"""Live checks against a running network (skipped when `scripts/run_all.py --evil-exit` is not up)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "dashboard"))
os.environ.setdefault("ONIONSIM_RUN_DIR", str(ROOT / "run"))

import labapi  # noqa: E402

pytestmark = pytest.mark.skipif(not labapi.network_up(), reason="OnionSim network not running")


def _dispatch(name: str, body: dict) -> dict:
    from onionsim.directory import ConsensusError

    try:
        return labapi.dispatch(name, body)
    except ConsensusError:
        pytest.skip("run dir authority.key does not match the running network (set ONIONSIM_RUN_DIR)")


def test_live_human_scene_captures_http_only() -> None:
    d = _dispatch("human", {})
    if d["source"] != "live":
        pytest.skip("Exit1 log not available (start with --evil-exit)")
    assert d["http"]["exit_saw"]["password"] == "lab-secret"
    assert d["https"]["exit_saw"] is None


def test_live_leak_shows_exit_not_client() -> None:
    d = _dispatch("leak", {})
    if d["source"] != "live":
        pytest.skip("live leak check unavailable (run dir mismatch)")
    assert d["tor"]["peer_ip"].startswith(("127.0.1.", "127.0.6."))   # Exit1-2, or Exit3+ in --realistic
    assert d["direct"]["peer_ip"] != d["tor"]["peer_ip"]


def test_live_badexit_scan_finds_evil_exit() -> None:
    d = _dispatch("badexit", {"scan": True})
    assert d["source"] == "live"
    assert "Exit1" in d["bad"] and "Exit2" not in d["bad"]
