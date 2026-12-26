"""Switchable traffic-shaping layer for OnionSim clients and exit relays.

Defence against end-to-end timing correlation. Two mechanisms, both applied to
the *sending* side of a link and invisible to an on-path observer:

* Dummy injection: inner RELAY ``DROP`` cells (RelCmd 7) that are encrypted
  exactly like data cells. Injected proportionally to real cells (``padding``)
  and as Poisson cover traffic while a circuit is active (``cover_pps``).
* Bounded random delay: each outgoing cell is held for U(0, max_delay_ms).
  Release times are monotone (FIFO), so cell order -- and therefore the
  per-hop AES-CTR keystream order -- is preserved and the added latency of any
  cell never exceeds ``max_delay_ms``.

Integration contract (one place in Client, one in ExitRelay):

    shaper = Shaper(send=<async fn(bytes)>, make_drop=<fn() -> 512B cell>, role="client")
    await shaper.start()
    # sending: encrypt the cell, then IMMEDIATELY (no await in between):
    shaper.submit_nowait(cell)
    # receiving: after decrypting a RELAY cell and reading RelCmd:
    if shaper.strip(rel_cmd): continue          # DROP -> discarded silently

``make_drop`` must return a fully onion-encrypted DROP cell for the far end of
the circuit (or None if none can be built yet). It is invoked at enqueue time, so the keystream counter order
equals the send order (the FIFO queue guarantees this).

Switching: ``ONIONSIM_SHAPING`` ("off" or "pad=0.5,cover=50,delay=100,seed=1")
sets the initial config; if ``ONIONSIM_SHAPING_FILE`` is set, its content is
polled every 0.5 s and applied live (used by the dashboard sliders).
"""
from __future__ import annotations

import asyncio
import logging
import os
import random
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Awaitable, Callable, Dict, Mapping, Optional, Tuple

log = logging.getLogger("onionsim.shaping")

RELAY_DROP = 7
ENV_CONFIG = "ONIONSIM_SHAPING"
ENV_FILE = "ONIONSIM_SHAPING_FILE"

SendFn = Callable[[bytes], Awaitable[None]]
DropFn = Callable[[], Optional[bytes]]  # None => no dummy possible right now


@dataclass(frozen=True)
class ShapingConfig:
    """Immutable shaping parameters.

    padding       expected dummy cells per real cell (0.5 -> +50 % cells)
    cover_pps     Poisson dummy rate (cells/s) while the circuit is active
    max_delay_ms  upper bound of the uniform per-cell hold time
    """

    enabled: bool = False
    padding: float = 0.0
    cover_pps: float = 0.0
    max_delay_ms: float = 0.0
    seed: Optional[int] = None

    def __post_init__(self) -> None:
        if self.padding < 0 or self.cover_pps < 0 or self.max_delay_ms < 0:
            raise ValueError("shaping parameters must be non-negative")
        if self.padding > 50 or self.cover_pps > 100_000 or self.max_delay_ms > 60_000:
            raise ValueError("shaping parameter out of sane range")

    @property
    def active(self) -> bool:
        return self.enabled and (self.padding > 0 or self.cover_pps > 0 or self.max_delay_ms > 0)

    @classmethod
    def from_string(cls, text: str) -> "ShapingConfig":
        text = (text or "").strip().lower()
        if text in ("", "off", "0", "none", "false"):
            return cls()
        values: Dict[str, float] = {}
        seed: Optional[int] = None
        aliases = {"pad": "padding", "padding": "padding", "cover": "cover_pps", "cover_pps": "cover_pps",
                   "delay": "max_delay_ms", "max_delay_ms": "max_delay_ms"}
        for token in text.split(","):
            token = token.strip()
            if not token or token == "on":
                continue
            if "=" not in token:
                raise ValueError(f"bad shaping token: {token!r}")
            key, raw = (p.strip() for p in token.split("=", 1))
            if key == "seed":
                seed = int(raw)
            elif key in aliases:
                values[aliases[key]] = float(raw[:-1]) / 100.0 if (raw.endswith("%") and key.startswith("pad")) else float(raw.rstrip("%"))
            else:
                raise ValueError(f"unknown shaping key: {key!r}")
        return cls(enabled=True, seed=seed, **values)

    def to_string(self) -> str:
        if not self.enabled:
            return "off"
        parts = [f"pad={self.padding:g}", f"cover={self.cover_pps:g}", f"delay={self.max_delay_ms:g}"]
        if self.seed is not None:
            parts.append(f"seed={self.seed}")
        return ",".join(parts)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "ShapingConfig":
        env = os.environ if env is None else env
        path = env.get(ENV_FILE)
        if path:
            try:
                return cls.from_string(Path(path).read_text().strip())
            except (OSError, ValueError):
                pass
        try:
            return cls.from_string(env.get(ENV_CONFIG, "off"))
        except ValueError as exc:
            log.error("invalid %s: %s -- shaping disabled", ENV_CONFIG, exc)
            return cls()


def shaping_requested(env: Optional[Mapping[str, str]] = None) -> bool:
    """True if shaping is configured (or live-switchable via ONIONSIM_SHAPING_FILE)."""
    env = os.environ if env is None else env
    return bool(env.get(ENV_FILE)) or ShapingConfig.from_env(env).active


@dataclass
class ShapingStats:
    real_cells: int = 0
    dummy_cells: int = 0
    dummy_received: int = 0
    delay_sum_s: float = 0.0
    delay_max_s: float = 0.0
    send_errors: int = 0

    @property
    def overhead(self) -> float:
        """Dummy cells sent per real cell sent."""
        return self.dummy_cells / self.real_cells if self.real_cells else 0.0

    @property
    def mean_delay_ms(self) -> float:
        total = self.real_cells + self.dummy_cells
        return 1000.0 * self.delay_sum_s / total if total else 0.0

    def snapshot(self) -> Dict[str, float]:
        return {"real_cells": self.real_cells, "dummy_cells": self.dummy_cells,
                "dummy_received": self.dummy_received, "overhead": round(self.overhead, 4),
                "mean_delay_ms": round(self.mean_delay_ms, 3),
                "max_delay_ms": round(self.delay_max_s * 1000.0, 3), "send_errors": self.send_errors}


class Shaper:
    """Order-preserving send scheduler with dummy injection and bounded delay."""

    def __init__(self, send: SendFn, make_drop: DropFn, config: Optional[ShapingConfig] = None,
                 role: str = "client", idle_s: float = 2.0) -> None:
        self._send = send
        self._make_drop = make_drop
        self._cfg = config if config is not None else ShapingConfig.from_env()
        self.role = role
        self._idle_s = idle_s
        self._rng = random.Random(self._cfg.seed)
        self._queue: "asyncio.Queue[Tuple[float, float, bytes]]" = asyncio.Queue()
        self._last_release = 0.0
        self._last_real = 0.0
        self._tasks: list[asyncio.Task] = []
        self._error: Optional[BaseException] = None
        self._file = os.environ.get(ENV_FILE)
        self._file_mtime = 0.0
        self.stats = ShapingStats()

    # ---- configuration -------------------------------------------------
    @property
    def config(self) -> ShapingConfig:
        return self._cfg

    def update(self, config: ShapingConfig) -> None:
        """Switch shaping at runtime; takes effect for the next submitted cell."""
        if config != self._cfg:
            log.info("[%s] shaping -> %s", self.role, config.to_string())
            self._cfg = config
            if config.seed is not None:
                self._rng.seed(config.seed)

    def set_params(self, **kwargs: float) -> None:
        self.update(replace(self._cfg, enabled=True, **kwargs))

    # ---- lifecycle -----------------------------------------------------
    async def start(self) -> None:
        if self._tasks:
            return
        loop = asyncio.get_running_loop()
        self._tasks = [loop.create_task(self._pump()), loop.create_task(self._cover())]
        if self._file:
            self._tasks.append(loop.create_task(self._watch_file()))

    async def stop(self, flush: bool = True, timeout: Optional[float] = None) -> None:
        if timeout is None:
            timeout = float(os.environ.get("ONIONSIM_FLUSH_TIMEOUT", "5.0"))
        if flush and self._error is None and self._tasks:
            try:
                await asyncio.wait_for(self._queue.join(), timeout)
            except asyncio.TimeoutError:
                log.warning("[%s] shaper flush timed out", self.role)
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []

    # ---- send path -----------------------------------------------------
    def submit_nowait(self, cell: bytes) -> None:
        """Queue an already-encrypted real cell. Call right after encrypting it."""
        if self._error is not None:
            raise ConnectionError(f"shaper link closed: {self._error!r}")
        cfg = self._cfg
        self._last_real = time.monotonic()
        self._enqueue(cell, real=True)
        if cfg.active and cfg.padding > 0:
            count = int(cfg.padding) + (1 if self._rng.random() < cfg.padding - int(cfg.padding) else 0)
            for _ in range(count):
                self._enqueue_dummy()

    async def submit(self, cell: bytes) -> None:
        self.submit_nowait(cell)
        await asyncio.sleep(0)

    def _enqueue_dummy(self) -> None:
        cell = self._make_drop()
        if cell:
            self._enqueue(cell, real=False)

    def _enqueue(self, cell: bytes, real: bool) -> None:
        now = time.monotonic()
        cfg = self._cfg
        delay = self._rng.uniform(0.0, cfg.max_delay_ms / 1000.0) if cfg.active else 0.0
        release = max(self._last_release, now + delay)  # monotone => FIFO, added delay <= max_delay
        self._last_release = release
        if real:
            self.stats.real_cells += 1
        else:
            self.stats.dummy_cells += 1
        self._queue.put_nowait((release, now, cell))

    async def _pump(self) -> None:
        while True:
            release, enqueued, cell = await self._queue.get()
            try:
                wait = release - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                held = time.monotonic() - enqueued
                self.stats.delay_sum_s += held
                self.stats.delay_max_s = max(self.stats.delay_max_s, held)
                await self._send(cell)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # link died: fail fast for producers, drain queue
                self.stats.send_errors += 1
                self._error = exc
                log.error("[%s] shaper send failed: %r", self.role, exc)
                while not self._queue.empty():
                    self._queue.get_nowait()
                    self._queue.task_done()
            finally:
                self._queue.task_done()

    async def _cover(self) -> None:
        while True:
            cfg = self._cfg
            if not (cfg.active and cfg.cover_pps > 0):
                await asyncio.sleep(0.1)
                continue
            await asyncio.sleep(self._rng.expovariate(cfg.cover_pps))
            if self._error is None and self._cfg.active and time.monotonic() - self._last_real <= self._idle_s:
                self._enqueue_dummy()

    async def _watch_file(self) -> None:
        path = Path(self._file or "")
        while True:
            try:
                mtime = path.stat().st_mtime
                if mtime != self._file_mtime:
                    self._file_mtime = mtime
                    self.update(ShapingConfig.from_string(path.read_text()))
            except (OSError, ValueError) as exc:
                log.debug("[%s] shaping file unreadable: %s", self.role, exc)
            await asyncio.sleep(0.5)

    def abort(self) -> None:
        """Synchronous, non-flushing stop (link already gone)."""
        for task in self._tasks:
            task.cancel()
        self._tasks = []
        self._error = self._error or ConnectionError("shaper aborted")

    # ---- receive path --------------------------------------------------
    def strip(self, rel_cmd: int) -> bool:
        """True if the decrypted relay cell is a DROP dummy and must be discarded."""
        if rel_cmd == RELAY_DROP:
            self.stats.dummy_received += 1
            return True
        return False
