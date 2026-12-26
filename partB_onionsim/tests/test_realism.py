"""Realism layer: topology/geo, socket link emulation, relay key log, live packet walk, multi-resource sites."""
from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import time
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "dashboard")]

from attacker import fingerprint, livearena  # noqa: E402
from onionsim import keylog, linkem, topology  # noqa: E402
from onionsim.webserver import FILES, SITE_NAMES, HttpRequest, WebApp, site_layout  # noqa: E402

RUN_DIR = Path(os.environ.get("ONIONSIM_RUN_DIR", ROOT / "run"))


def _net_up() -> bool:
    try:
        socket.create_connection(("127.0.0.10", 7000), 0.3).close()
        return (RUN_DIR / "keylog.jsonl").is_file() and os.geteuid() == 0
    except OSError:
        return False


# ---------------------------------------------------------------- topology
def test_address_plan_keeps_locked_base() -> None:
    assert topology.relay_table()["R1"] == ("127.0.1.1", 8001) and topology.relay_table()["R8"] == ("127.0.1.8", 8008)
    assert topology.exit_table() == {"Exit1": ("127.0.1.9", 8009), "Exit2": ("127.0.1.10", 8010)}
    big = {**topology.relay_table(60), **topology.exit_table(12)}
    addrs = list(big.values())
    assert len(set(addrs)) == len(addrs) and all(ip.startswith("127.") for ip, _ in addrs)
    with pytest.raises(ValueError):
        topology.relay_table(61)


def test_geo_is_deterministic_and_plausible() -> None:
    assert topology.country_of("R7") == topology.country_of("R7")
    assert topology.one_way_ms("CLIENT", "R1") >= 3
    assert topology.one_way_ms("R1", "R1") == topology.INTRA_COUNTRY_MS
    bws = [topology.bandwidth_kbps(f"R{i}") for i in range(1, 61)]
    assert 150 <= min(bws) and max(bws) <= 40000 and len(set(bws)) > 40
    assert topology.name_of_ip("127.0.5.20") == "R20" and topology.name_of_ip("127.0.3.7") == "Client7"


# ---------------------------------------------------------------- link emulation
def test_geo_config_parsing() -> None:
    assert linkem.config("off") is None
    assert linkem.config("on,scale=0.5")["scale"] == 0.5
    with pytest.raises(ValueError):
        linkem.config("on,warp=9")


def test_delayed_writer_keeps_order_delays_and_flushes_on_close() -> None:
    got: list = []

    async def main() -> float:
        done = asyncio.Event()

        async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            while data := await r.read(65536):
                got.append(data)
            done.set()
            w.close()

        srv = await asyncio.start_server(handler, "127.0.2.60", 0)
        port = srv.sockets[0].getsockname()[1]
        _, w = await asyncio.open_connection("127.0.2.60", port)
        dw = linkem.DelayedWriter(w, delay_s=0.05, rate_bps=1e6, jitter=0.5)
        t0 = time.monotonic()
        for i in range(200):  # jitter would reorder equal-deadline timers if the writer were naive
            dw.write(i.to_bytes(2, "big") * 256)
        dw.close()  # must still deliver everything in flight
        await asyncio.wait_for(done.wait(), 5)
        srv.close()
        return time.monotonic() - t0

    elapsed = asyncio.run(main())
    data = b"".join(got)
    assert len(data) == 200 * 512
    assert [int.from_bytes(data[i * 512:i * 512 + 2], "big") for i in range(200)] == list(range(200))
    assert elapsed >= 0.05 + 200 * 512 / 1e6 * 0.9


# ---------------------------------------------------------------- key log
def test_keylog_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kl = tmp_path / "keylog.jsonl"
    monkeypatch.setenv("ONIONSIM_KEYLOG", str(kl))
    k = {n: "00" * 16 for n in ("kf", "kb", "ivf", "ivb")} | {"df": "11" * 32, "db": "22" * 32}
    keylog.write({"ev": "create", "relay": "R1", "relay_ip": "127.0.1.1", "relay_port": 8001, "prev": "127.0.3.40", "in_id": 7, "keys": k})
    keylog.write({"ev": "extend", "relay": "R1", "relay_ip": "127.0.1.1", "prev": "127.0.3.40", "in_id": 7, "out_id": 99, "next": "127.0.1.9"})
    keylog.write({"ev": "create", "relay": "Exit1", "relay_ip": "127.0.1.9", "relay_port": 8009, "prev": "127.0.1.1", "in_id": 99, "keys": k})
    hops = keylog.chain(kl, "127.0.1.1", "127.0.3.40", 7)
    assert [h["relay"] for h in hops] == ["R1", "Exit1"] and hops[1]["in_id"] == 99
    assert oct(kl.stat().st_mode & 0o777) == "0o600"


# ---------------------------------------------------------------- web server: files, uploads, sites
def test_files_uploads_and_sites() -> None:
    app = WebApp()
    resp = app.handle(HttpRequest("POST", "/upload?name=a.txt", "HTTP/1.1", {}, b"hello"), "http", "127.0.1.9")
    assert b"201 Created" in resp and json.loads(resp.split(b"\r\n\r\n", 1)[1])["size"] == 5
    assert app.handle(HttpRequest("GET", "/uploads/a.txt", "HTTP/1.1", {}, b""), "http").endswith(b"hello")
    assert b"400" in app.handle(HttpRequest("POST", "/upload?name=../x", "HTTP/1.1", {}, b"x"), "http")[:20]
    assert app.handle(HttpRequest("GET", "/files/grades.csv", "HTTP/1.1", {}, b""), "http").endswith(FILES["grades.csv"])
    html_size, sizes = site_layout("bank")
    page = app.handle(HttpRequest("GET", "/site/bank", "HTTP/1.1", {}, b""), "http")
    assert page.count(b'src="/site/bank/r/') == len(sizes)
    res = app.handle(HttpRequest("GET", "/site/bank/r/0", "HTTP/1.1", {}, b""), "http")
    assert len(res.split(b"\r\n\r\n", 1)[1]) == sizes[0]
    assert len(SITE_NAMES) == 40 and len({site_layout(s) for s in SITE_NAMES}) == 40


# ---------------------------------------------------------------- open-world WF scoring
def test_open_world_eval_separable() -> None:
    rng = np.random.default_rng(0)

    def tr(n: int) -> tuple:
        d = rng.choice([-1, 1], size=n, p=[.8, .2])
        return np.linspace(0, n / 100, n), d

    mon = {f"s{i}": [tr(60 + 120 * i) for _ in range(8)] for i in range(3)}
    unmon = [tr(int(rng.integers(900, 1400))) for _ in range(12)]
    ow = fingerprint.open_world_eval(mon, unmon, np.random.default_rng(1))
    assert ow["tpr"] > 0.5 and ow["fpr"] < 0.4 and 0 <= ow["precision"] <= 1


def test_livearena_validates() -> None:
    with pytest.raises(ValueError):
        livearena.run(RUN_DIR, ROOT / "analysis", ["R1"], users=99)
    with pytest.raises(ValueError):
        livearena.run(RUN_DIR, ROOT / "analysis", ["R1"], guard_mode="sticky-3")


# ---------------------------------------------------------------- live packet walk (needs the running network + root)
@pytest.mark.skipif(not _net_up(), reason="needs a running OnionSim network with key log (ONIONSIM_RUN_DIR) and root")
def test_live_walk_decrypts_every_hop() -> None:
    import livewalk
    rel = [r for r in livewalk.consensus(RUN_DIR)]
    mids = [r.nickname for r in rel if not r.is_exit and socket.socket().connect_ex((r.address, r.port)) == 0][:2]
    ex = [r.nickname for r in rel if r.is_exit and r.nickname != "Exit1" and socket.socket().connect_ex((r.address, r.port)) == 0][:1]
    out = livewalk.run_live_walk(RUN_DIR, mids + ex, "download", filename="secret-report.txt")
    assert out["result"]["match"]
    cmds = {s["rp"]["cmd_name"] for s in out["steps"] if s.get("rp")}
    assert {"EXTEND", "EXTENDED", "BEGIN", "CONNECTED", "DATA"} <= cmds
    begin = next(s for s in out["steps"] if s.get("rp") and s["rp"]["cmd_name"] == "BEGIN")
    assert begin["dst"]["name"] == ex[0] and begin["src"]["name"] == mids[-1]
    assert all(len(s["wire"]) == 1024 for s in out["steps"] if not s["tcp"])
