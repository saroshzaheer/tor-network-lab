"""Proof-of-work for onion-service introductions (anti-DoS), plus a flood simulator.

Real part (used by the lab and unit tests): hashcash puzzles over SHA-256.
    solve(challenge, bits) -> (nonce, hashes)     verify(challenge, nonce, bits) -> bool
A puzzle of `bits` costs on average 2**bits hashes to solve and exactly one hash to verify.

Simulated part: `simulate_flood()` is a 0.1 s discrete-time queueing model of an onion service whose
introduction handling is the scarce resource (each INTRODUCE2 means building a rendezvous circuit).
  * PoW off: requests are served FIFO; a botnet flooding at thousands of req/s fills the queue and legitimate
    clients are dropped or time out.
  * PoW on : the service raises the puzzle difficulty while its queue is long and lowers it when calm
    (like Tor's effort-based scheme).  Attackers are limited by their total hash rate, legitimate users
    just solve a small puzzle.
All rates are parameters; the hash rate defaults to what THIS machine measures with hashlib.
"""
from __future__ import annotations

import hashlib
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

MAX_BITS = 28


def _lz_bits(digest: bytes) -> int:
    n = int.from_bytes(digest, "big")
    return len(digest) * 8 - n.bit_length()


def verify(challenge: bytes, nonce: int, bits: int) -> bool:
    if not 0 <= bits <= MAX_BITS or nonce < 0:
        return False
    return _lz_bits(hashlib.sha256(challenge + nonce.to_bytes(8, "big")).digest()) >= bits


def solve(challenge: bytes, bits: int, max_hashes: int = 1 << 26) -> Tuple[int, int]:
    """Find a nonce; returns (nonce, hashes_tried).  Raises ValueError if bits is out of range / budget exceeded."""
    if not 0 <= bits <= MAX_BITS:
        raise ValueError(f"bits must be 0..{MAX_BITS}")
    sha = hashlib.sha256
    nonce = 0
    while nonce < max_hashes:
        if _lz_bits(sha(challenge + nonce.to_bytes(8, "big")).digest()) >= bits:
            return nonce, nonce + 1
        nonce += 1
    raise ValueError("hash budget exhausted")


# ------------------------------------------------------------------ INTRODUCE1 proof-of-work (wire format)
POW_MAGIC = b"PW1"
POW_TRAILER = len(POW_MAGIC) + 1 + 8          # magic | effort bits (1) | nonce (8)


def intro_challenge(seed: bytes, sealed: bytes) -> bytes:
    """Puzzle bound to this exact introduction (seed from the descriptor + hash of the sealed blob)."""
    return seed + hashlib.sha256(b"onionsim-intro-pow" + sealed).digest()[:16]


def attach(seed: bytes, bits: int, sealed: bytes) -> Tuple[bytes, int]:
    """Solve the puzzle for `sealed`; returns (trailer + sealed, hashes spent)."""
    nonce, hashes = solve(intro_challenge(seed, sealed), bits)
    return POW_MAGIC + bytes([bits]) + nonce.to_bytes(8, "big") + sealed, hashes


def split(rest: bytes) -> Tuple[int, Optional[int], bytes]:
    """INTRODUCE body after auth_pub -> (claimed bits, nonce or None, sealed blob)."""
    if rest[:len(POW_MAGIC)] == POW_MAGIC and len(rest) > POW_TRAILER:
        return rest[3], int.from_bytes(rest[4:12], "big"), rest[POW_TRAILER:]
    return 0, None, rest


def effort_of(seed: bytes, rest: bytes) -> Tuple[int, bytes, bool]:
    """Verified effort (0 if missing or invalid), sealed blob, and whether a claimed proof was invalid."""
    bits, nonce, sealed = split(rest)
    if nonce is None or bits == 0:
        return 0, sealed, False
    ok = verify(intro_challenge(seed, sealed), nonce, bits)
    return (bits if ok else 0), sealed, not ok


def measure_hashrate(seconds: float = 0.15) -> float:
    sha, blob, n = hashlib.sha256, os.urandom(32), 0
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        for i in range(2000):
            sha(blob + i.to_bytes(8, "big")).digest()
        n += 2000
    return n / seconds


def live_puzzle(bits: int) -> Dict[str, Any]:
    """Solve and verify one real puzzle; used by the UI to show the asymmetry of work."""
    bits = max(0, min(int(bits), 22))
    ch = os.urandom(16)
    t0 = time.perf_counter()
    nonce, hashes = solve(ch, bits)
    t_solve = time.perf_counter() - t0
    t1 = time.perf_counter()
    ok = verify(ch, nonce, bits)
    t_ver = time.perf_counter() - t1
    return {"bits": bits, "challenge": ch.hex(), "nonce": nonce, "hashes": hashes, "solve_ms": round(t_solve * 1000, 3),
            "verify_us": round(t_ver * 1e6, 2), "valid": ok, "expected_hashes": 2 ** bits}


def simulate_flood(pow_on: bool = False, duration: float = 60.0, attack_start: float = 10.0, attack_end: float = 45.0,
                   legit_rate: float = 8.0, attack_rate: float = 3000.0, service_capacity: float = 60.0,
                   queue_limit: int = 400, timeout_s: float = 6.0, attacker_hashrate: float = 6e6,
                   client_hashrate: float = 5e5, seed: int = 1, toggle_at: Optional[float] = None) -> Dict[str, Any]:
    """One run.  With `toggle_at`, PoW is `not pow_on` before that time and `pow_on` after it."""
    if not (10 <= duration <= 300 and 0 <= attack_start < attack_end <= duration):
        raise ValueError("duration 10..300 and 0 <= attack_start < attack_end <= duration")
    if not (0 < legit_rate <= 200 and 0 <= attack_rate <= 100_000 and 5 <= service_capacity <= 2000):
        raise ValueError("legit_rate 1..200, attack_rate 0..100000, service_capacity 5..2000")
    rng = np.random.default_rng(seed)
    dt = 0.1
    steps = int(duration / dt)
    bits = 0.0
    q_att = q_leg = 0.0          # PoW off: one FIFO queue (attackers + legit); PoW on: current-effort tier
    old_att = old_leg = 0.0      # PoW on: backlog queued at lower effort (served last, trimmed when stale)
    keys = ("t", "queue", "legit_ok", "legit_fail", "attack_served", "difficulty", "legit_success", "attack_load")
    series: Dict[str, List[float]] = {k: [] for k in keys}
    tot_ok = tot_fail = win_ok = win_fail = 0
    waits: List[float] = []
    served_a_acc = a_in_acc = 0.0
    for s in range(steps):
        t = s * dt
        on = pow_on if toggle_at is None else (pow_on if t >= toggle_at else not pow_on)
        attacking = attack_start <= t < attack_end
        if on:
            q_now = q_att + q_leg + old_att + old_leg
            old_bits = bits
            if q_now > 0.2 * queue_limit:
                bits = min(bits + 0.5, 20.0)
            elif q_now < 0.05 * queue_limit:
                bits = max(bits - 0.25, 4.0)
            if int(bits) > int(old_bits):  # tier change: everything queued so far now has lower effort than newcomers
                old_att, old_leg, q_att, q_leg = old_att + q_att, old_leg + q_leg, 0.0, 0.0
        else:
            bits = 0.0
        work = 2.0 ** bits if on else 1.0
        n_leg = int(rng.poisson(legit_rate * dt))
        a_in = 0.0
        if attacking:
            a_in = min(attack_rate * dt, attacker_hashrate * dt / work) if on else attack_rate * dt
        # legit outcome is decided on arrival: it waits for the requests ahead of it in ITS priority tier
        ok_n = fail_n = 0
        for _ in range(n_leg):
            ahead = q_att + q_leg
            wait = ahead / service_capacity
            solve_t = float(rng.exponential(work / client_hashrate)) if on else 0.0
            full = (q_att + q_leg + old_att + old_leg) >= queue_limit
            if full or wait + solve_t > timeout_s:
                fail_n += 1
            else:
                ok_n += 1
                waits.append(wait + solve_t)
        q_leg += ok_n
        room = max(queue_limit - q_att - q_leg - old_att - old_leg, 0.0)
        q_att += min(a_in, room)
        # service: current tier first, then the stale backlog (PoW on only)
        cap = service_capacity * dt
        served = served_a = 0.0
        for qa, ql in ((q_att, q_leg),) + (((old_att, old_leg),) if on else ()):
            tot = qa + ql
            take = min(cap, tot)
            if take > 0:
                served += take
                served_a += take * qa / tot
                cap -= take
                if qa is q_att and ql is q_leg:
                    q_att, q_leg = qa - take * qa / tot, ql - take * ql / tot
                else:
                    old_att, old_leg = qa - take * qa / tot, ql - take * ql / tot
            if cap <= 1e-9:
                break
        if on:  # stale low-effort backlog that can no longer be served in time is trimmed
            limit = service_capacity * timeout_s
            if old_att + old_leg > limit:
                f = limit / (old_att + old_leg)
                old_att, old_leg = old_att * f, old_leg * f
        tot_ok += ok_n
        tot_fail += fail_n
        win_ok += ok_n
        win_fail += fail_n
        served_a_acc += served_a
        a_in_acc += a_in
        if s % 10 == 9:
            series["t"].append(round(t + dt, 1))
            series["queue"].append(round(q_att + q_leg + old_att + old_leg, 1))
            series["legit_ok"].append(win_ok)
            series["legit_fail"].append(win_fail)
            series["legit_success"].append(round(win_ok / max(win_ok + win_fail, 1), 3))
            series["attack_served"].append(round(served_a_acc, 1))
            series["difficulty"].append(round(bits, 2))
            series["attack_load"].append(round(min(a_in_acc, 1e5), 1))
            win_ok = win_fail = 0
            served_a_acc = a_in_acc = 0.0
    in_att = [i for i, tt in enumerate(series["t"]) if attack_start < tt <= attack_end]
    during = [series["legit_success"][i] for i in in_att]
    return {"pow_on": pow_on, "toggle_at": toggle_at, "series": series,
            "summary": {"legit_success_overall": round(tot_ok / max(tot_ok + tot_fail, 1), 4),
                        "legit_success_during_attack": round(float(np.mean(during)), 4) if during else None,
                        "median_wait_s": round(float(np.median(waits)), 3) if waits else None,
                        "peak_queue": max(series["queue"]), "max_difficulty_bits": max(series["difficulty"])},
            "params": {"attack_rate": attack_rate, "service_capacity": service_capacity, "legit_rate": legit_rate,
                       "attacker_hashrate": attacker_hashrate, "client_hashrate": client_hashrate,
                       "attack_start": attack_start, "attack_end": attack_end, "duration": duration}}


def compare(**kw: Any) -> Dict[str, Any]:
    return {"off": simulate_flood(pow_on=False, **kw), "on": simulate_flood(pow_on=True, **kw)}
