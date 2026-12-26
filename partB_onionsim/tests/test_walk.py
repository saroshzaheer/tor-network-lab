"""Packet Walk engine: multi-path selection, file upload/download, per-hop frames."""
from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "dashboard")]

import labapi  # noqa: E402
import walk  # noqa: E402


def test_candidate_paths_vary_and_selftest() -> None:
    ps = walk.candidate_paths(5, seed=4)
    assert {p["hops"] for p in ps} >= {3, 4, 5, 6} and all(p["selftest_ok"] for p in ps)
    assert all(p["path"][-1] in walk.EXITS and len(set(p["path"])) == len(p["path"]) for p in ps)


@pytest.mark.parametrize("hops", [3, 4, 5, 6])
def test_text_walk_every_hop_peels_one_layer(hops: int) -> None:
    path = [f"R{i}" for i in range(1, hops)] + ["Exit1"]
    r = walk.run_walk(path, "text", text="hello")
    fwd0 = [s for s in r["steps"] if s["cell"] == 0 and s["dir"] == "fwd"]
    assert len(fwd0) == hops + 1 and fwd0[-1]["tcp"]
    assert [s["layers_left"] for s in fwd0[:-1]] == list(range(hops, 0, -1))
    assert fwd0[hops - 1]["rp"]["cmd_name"] == "BEGIN" and bytes.fromhex(fwd0[hops - 1]["rp"]["data_hex"]) == b"127.0.2.1:9001"
    assert all(len(bytes.fromhex(s["wire"])) == 512 for s in r["steps"] if not s["tcp"])


def test_upload_roundtrip_and_chunking() -> None:
    data = bytes(range(256)) * 8
    r = walk.run_walk(["R1", "R2", "Exit2"], "upload", filename="a.bin", data=data)
    assert r["result"]["match"] and r["result"]["size"] == 2048
    assert sum(1 for c in r["cells"] if c["cmd"] == "DATA" and c["dir"] == "fwd") >= 5


def test_download_roundtrip_and_tamper_free() -> None:
    r = walk.run_walk(["R3", "R4", "R5", "Exit1"], "download", filename="logo.bin")
    assert r["result"]["match"]
    assert hashlib.sha256(base64.b64decode(r["result"]["file_b64"])).hexdigest() == r["result"]["sha256"]


@pytest.mark.parametrize("path", [["R1", "R1", "Exit1"], ["R1", "R2", "R3"], ["R1", "Exit1"], ["R1", "R2", "R3", "R4", "R5", "R6", "Exit1"]])
def test_bad_paths_rejected(path: list) -> None:
    with pytest.raises(ValueError):
        walk.validate_path(path)


def test_api_validation() -> None:
    with pytest.raises(ValueError):
        labapi.dispatch("walk_start", {"path": ["R1", "R2", "Exit1"], "mode": "upload", "data_b64": "!!"})
    with pytest.raises(ValueError):
        labapi.dispatch("walk_start", {"path": ["R1", "R2", "Exit1"], "mode": "download", "filename": "../etc/passwd"})
    assert labapi.dispatch("walk_paths", {"seed": 1})["paths"]
