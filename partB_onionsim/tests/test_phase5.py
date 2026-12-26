"""Phase 5 tests: shaping layer, attacker pipeline, capture parser."""
from __future__ import annotations

import asyncio
import json
import random
import socket
import struct
import time
from pathlib import Path

import pytest

from attacker.capture import Collector, Event, Packet, iter_pcap, parse_frame
from attacker.correlate import correlate
from attacker.score import build_truth, evaluate
from onionsim.shaping import RELAY_DROP, Shaper, ShapingConfig


def test_config_parsing_roundtrip() -> None:
    cfg = ShapingConfig.from_string("pad=50%,cover=20,delay=80,seed=3")
    assert cfg.active and cfg.padding == 0.5 and cfg.cover_pps == 20 and cfg.max_delay_ms == 80
    assert ShapingConfig.from_string(cfg.to_string()) == cfg
    assert not ShapingConfig.from_string("off").active
    with pytest.raises(ValueError):
        ShapingConfig.from_string("bogus=1")


def test_shaper_preserves_order_bounds_delay_and_strips() -> None:
    async def run() -> Shaper:
        sent: list[bytes] = []

        async def send(c: bytes) -> None:
            sent.append(c)

        shaper = Shaper(send, lambda: b"D", ShapingConfig.from_string("pad=1.5,cover=100,delay=60,seed=1"))
        await shaper.start()
        for i in range(40):
            shaper.submit_nowait(b"R%d" % i)
            await asyncio.sleep(0.003)
        await shaper.stop()
        assert [c for c in sent if c.startswith(b"R")] == [b"R%d" % i for i in range(40)]
        return shaper

    shaper = asyncio.run(run())
    assert shaper.stats.dummy_cells >= 40
    assert shaper.stats.delay_max_s <= 0.060 + 0.05
    assert shaper.strip(RELAY_DROP) and not shaper.strip(2)


def _synthetic(n: int, jitter: float, seed: int = 1):
    rng = random.Random(seed)
    events, truth = [], {}
    for c in range(1, n + 1):
        t = rng.uniform(0, 1)
        while t < 30:
            t += rng.uniform(0.4, 2.5)
            size = rng.choice((50, 100, 250, 500)) * 1024
            events.append(Event(int((1000 + t) * 1e9), "B", f"127.0.1.9:{50000 + c}_{int(t * 10)}", "d", size))
            events.append(Event(int((1000 + t + 0.02 + rng.gauss(0, jitter)) * 1e9), "A", f"127.0.3.{c}", "d", size))
            truth[f"127.0.1.9:{50000 + c}_{int(t * 10)}"] = f"127.0.3.{c}"
    return events, truth


def test_attack_beats_random_and_defence_hurts() -> None:
    ev, truth = _synthetic(8, 0.0)
    clean = evaluate(correlate(ev), truth, 8)
    ev2, truth2 = _synthetic(8, 0.6)
    noisy = evaluate(correlate(ev2), truth2, 8)
    assert clean["top1_accuracy"] > 3 * clean["random_baseline"]
    assert noisy["top1_accuracy"] < clean["top1_accuracy"]


def test_truth_join_by_exit_time_and_size(tmp_path: Path) -> None:
    t0 = 1_000.0
    events = [Event(int((t0 + 0.01) * 1e9), "B", "127.0.1.9:40000", "d", 51200 + 225)]
    truth_file = tmp_path / "truth.jsonl"
    rows = [{"event": "transfer", "client": "127.0.3.4", "exit": "127.0.1.9:8009", "kb": 50, "ok": True,
             "t_start": t0, "t_end": t0 + 0.05},
            {"event": "transfer", "client": "127.0.3.9", "exit": "127.0.1.10:8010", "kb": 50, "ok": True,
             "t_start": t0, "t_end": t0 + 0.05}]
    truth_file.write_text("\n".join(json.dumps(r) for r in rows))
    assert build_truth(events, [truth_file]) == {"127.0.1.9:40000": "127.0.3.4"}


def test_capture_classifies_and_reads_pcap(tmp_path: Path) -> None:
    def frame(src: str, sport: int, dst: str, dport: int, payload: bytes) -> bytes:
        tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
        return b"\0" * 12 + b"\x08\x00" + ip + tcp

    pcap = tmp_path / "t.pcap"
    with open(pcap, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate((frame("127.0.1.3", 8003, "127.0.3.7", 40001, b"\x00" * 512),
                                frame("127.0.2.1", 9001, "127.0.1.9", 40002, b"HTTP/1.1 200 OK\r\n\r\n"))):
            fh.write(struct.pack("<IIII", 5 + i, 0, len(fr), len(fr)) + fr)
    col = Collector.from_pcap(pcap)
    assert [(e.point, e.key, e.direction, e.nbytes) for e in col.events] == [
        ("A", "127.0.3.7", "d", 512), ("B", "127.0.1.9:40002", "d", 19)]
    assert col.links["exit-server"].plain_http == 1
    assert parse_frame(b"\x00" * 10) is None and len(list(iter_pcap(pcap))) == 2
