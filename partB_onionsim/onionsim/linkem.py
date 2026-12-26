"""Link emulation on real sockets: geographic propagation delay, jitter and per-relay bandwidth.

Enabled with ``ONIONSIM_GEO`` (run_all ``--geo``).  Every sender wraps its asyncio StreamWriter; bytes are
released to the kernel only when they would have arrived over a WAN link:

    tx_end  = max(now, previous tx_end) + len / bandwidth        (serialisation at the sender's rate)
    arrival = tx_end + one_way_delay * (1 + jitter * N(0,1))      (propagation, FIFO-preserving)

Delays come from :mod:`onionsim.topology` (country per relay, region-to-region one-way latency).  This works
without root and inside containers; on Kali ``scripts/netem_profiles.sh geo`` can additionally add kernel-level
loss with tc netem.

``ONIONSIM_GEO`` values: ``off`` (default), ``on``, or ``on,scale=0.5,jitter=0.15`` (scale multiplies delays).
"""
from __future__ import annotations

import asyncio
import collections
import contextlib
import os
import random
from typing import Any, Deque, Dict, Optional, Tuple

from . import topology

_BACKLOG_LIMIT = 4096  # queued writes before drain() applies back-pressure


def config(env: Optional[str] = None) -> Optional[Dict[str, float]]:
    raw = (os.environ.get("ONIONSIM_GEO", "off") if env is None else env).strip().lower()
    if raw in ("", "off", "0", "false", "no"):
        return None
    parts = raw.split(",")
    if parts[0] not in ("on", "1", "true", "yes", "geo"):
        raise ValueError(f"bad ONIONSIM_GEO value {raw!r}")
    cfg = {"scale": 1.0, "jitter": 0.12}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        if k not in cfg:
            raise ValueError(f"unknown ONIONSIM_GEO option {k!r}")
        cfg[k] = float(v)
    if not 0 <= cfg["scale"] <= 10 or not 0 <= cfg["jitter"] <= 1:
        raise ValueError("scale must be 0..10 and jitter 0..1")
    return cfg


class DelayedWriter:
    """Drop-in for asyncio.StreamWriter that releases bytes after WAN-like delay at a bounded rate."""

    def __init__(self, writer: asyncio.StreamWriter, delay_s: float, rate_bps: float, jitter: float,
                 rng: Optional[random.Random] = None) -> None:
        self._w = writer
        self.delay_s, self.rate_bps, self.jitter = delay_s, rate_bps, jitter
        self._rng = rng or random.Random()
        self._loop = asyncio.get_running_loop()
        self._tx_end = 0.0
        self._last_due = 0.0
        self._pending = 0
        self._idle = asyncio.Event()
        self._idle.set()
        self._close_req = False
        self._eof_req = False
        self._queue: Deque[Tuple[float, bytes]] = collections.deque()
        self._timer: Optional[asyncio.TimerHandle] = None

    def write(self, data: bytes) -> None:
        if self._w.is_closing() or self._close_req:
            raise ConnectionResetError("link closed")
        now = self._loop.time()
        start = max(now, self._tx_end)
        self._tx_end = start + len(data) / self.rate_bps
        prop = max(0.0, self.delay_s * (1.0 + self.jitter * self._rng.gauss(0.0, 1.0)))
        due = max(self._tx_end + prop, self._last_due)
        self._last_due = due
        self._pending += 1
        self._idle.clear()
        self._queue.append((due, bytes(data)))
        if self._timer is None:
            self._timer = self._loop.call_at(due, self._release)

    def _release(self) -> None:
        # one timer at a time over an ordered deque: asyncio's timer heap is not stable for equal deadlines,
        # and onion layers (AES-CTR) break if two cells of one link swap places.
        self._timer = None
        now = self._loop.time()
        while self._queue and self._queue[0][0] <= now + 1e-4:
            _, data = self._queue.popleft()
            self._pending -= 1
            if not self._w.is_closing():
                self._w.write(data)
        if self._queue:
            self._timer = self._loop.call_at(self._queue[0][0], self._release)
            return
        self._idle.set()
        if self._eof_req and not self._w.is_closing():
            self._eof_req = False
            with contextlib.suppress(OSError, RuntimeError):
                self._w.write_eof()
        if self._close_req:
            self._w.close()

    def close(self) -> None:
        """Close after every delayed byte has been released (a real link delivers in-flight data)."""
        if self._pending:
            self._close_req = True
        else:
            self._w.close()

    def write_eof(self) -> None:
        if self._pending:
            self._eof_req = True
        else:
            self._w.write_eof()

    def is_closing(self) -> bool:
        return self._close_req or self._w.is_closing()

    async def wait_closed(self) -> None:
        await self._idle.wait()
        await self._w.wait_closed()

    async def drain(self) -> None:
        if self._pending > _BACKLOG_LIMIT:
            await self._idle.wait()
        await self._w.drain()

    @property
    def pending(self) -> int:
        return self._pending

    def __getattr__(self, item: str) -> Any:  # close, is_closing, get_extra_info, wait_closed, transport ...
        return getattr(self._w, item)


def wrap(writer: Any, src: str, dst: str, cfg: Optional[Dict[str, float]] = None) -> Any:
    """Wrap ``writer`` for bytes travelling src -> dst (names or 127.x IPs); returns it unchanged when geo is off."""
    cfg = config() if cfg is None else cfg
    if cfg is None or isinstance(writer, DelayedWriter):
        return writer
    a = src if not src.startswith("127.") else topology.name_of_ip(src)
    b = dst if not dst.startswith("127.") else topology.name_of_ip(dst)
    delay = topology.one_way_ms(a, b) / 1000.0 * cfg["scale"]
    if a.startswith("Client"):
        rate = 2_500_000.0  # 20 Mbit/s home uplink
    elif a in ("Web", "Onion"):
        rate = 12_500_000.0
    else:
        rate = topology.bandwidth_kbps(a) * 1000.0
    return DelayedWriter(writer, delay, rate, cfg["jitter"])


def peer_name(writer: Any) -> str:
    peer = writer.get_extra_info("peername") or ("?", 0)
    return topology.name_of_ip(str(peer[0]))
