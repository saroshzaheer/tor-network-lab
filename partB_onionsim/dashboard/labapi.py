"""War Room lab API: HTTP-agnostic handlers behind /api/lab/*.

Every handler takes a parsed JSON dict and returns a JSON-serialisable dict.  Handlers that can run against the
*real* OnionSim network (human-error scene, leak check, bad-exit scan) do so when the network is up
(``source: "live"``) and fall back to a clearly-labelled model otherwise (``source: "model"``).
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RUN_DIR = Path(os.environ.get("ONIONSIM_RUN_DIR", ROOT / "run"))
WEB = ("127.0.2.1", 9001)
AUTH = ("127.0.0.10", 7000)
_CACHE: Dict[str, Any] = {}


def _num(body: Dict[str, Any], key: str, default: float, lo: float, hi: float) -> float:
    v = body.get(key, default)
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise ValueError(f"{key} must be a number")
    if not lo <= v <= hi:
        raise ValueError(f"{key} must be in {lo}..{hi}")
    return float(v)


def _up(addr: tuple[str, int]) -> bool:
    try:
        with socket.create_connection(addr, timeout=0.4):
            return True
    except OSError:
        return False


def network_up() -> bool:
    return _up(AUTH) and _up(WEB) and (RUN_DIR / "authority.key").is_file()


def _client_cls() -> Any:
    from onionsim import client as cl  # imported lazily: needs `cryptography`
    return cl


# ---------------------------------------------------------------------------------------------------- status
def status(_: Dict[str, Any]) -> Dict[str, Any]:
    bad = RUN_DIR / "badexits.json"
    return {"network_up": network_up(), "run_dir": str(RUN_DIR),
            "badexits": json.loads(bad.read_text()) if bad.is_file() else None,
            "modules": ["guard", "wf", "pow", "human", "leak", "opsec", "badexit", "fingerprint"]}


# ---------------------------------------------------------------------------------------------------- 1 guard
def guard(body: Dict[str, Any]) -> Dict[str, Any]:
    from attacker import guardsim
    return guardsim.run(f_guard=_num(body, "f_guard", 0.05, 0.001, 0.5), f_exit=_num(body, "f_exit", 0.05, 0.001, 0.5),
                        users=int(_num(body, "users", 8000, 500, 50000)), days=int(_num(body, "days", 365, 30, 1460)),
                        circuits_per_day=int(_num(body, "circuits_per_day", 10, 1, 100)),
                        rotation_days=int(_num(body, "rotation_days", 120, 7, 365)), seed=int(_num(body, "seed", 1, 0, 10**6)))


# ---------------------------------------------------------------------------------------------------- 2 website fingerprinting
def wf(body: Dict[str, Any]) -> Dict[str, Any]:
    from attacker import fingerprint
    per_class, seed = int(_num(body, "per_class", 24, 8, 80)), int(_num(body, "seed", 1, 0, 10**6))
    key = f"wf:{per_class}:{seed}"
    if key not in _CACHE:
        _CACHE[key] = fingerprint.sweep(per_class=per_class, seed=seed, repeats=4)
    out = dict(_CACHE[key])
    if body.get("live") and network_up():
        out["live"] = fingerprint.live_report(str(RUN_DIR), per_class=int(_num(body, "live_per_class", 10, 4, 30)))
    return out


# ---------------------------------------------------------------------------------------------------- 3 PoW
def pow_(body: Dict[str, Any]) -> Dict[str, Any]:
    from onionsim import pow as powmod
    res = powmod.compare(duration=_num(body, "duration", 60, 20, 180), attack_rate=_num(body, "attack_rate", 3000, 100, 20000),
                         legit_rate=_num(body, "legit_rate", 8, 1, 100), service_capacity=_num(body, "capacity", 60, 10, 500),
                         seed=int(_num(body, "seed", 1, 0, 10**6)))
    res["puzzle"] = powmod.live_puzzle(int(_num(body, "bits", 16, 4, 22)))
    return res


def pow_solve(body: Dict[str, Any]) -> Dict[str, Any]:
    from onionsim import pow as powmod
    return powmod.live_puzzle(int(_num(body, "bits", 16, 4, 22)))


# ---------------------------------------------------------------------------------------------------- 4 human error
_SECRET_RE = re.compile(r"INTERCEPTED (\{.*\})")


async def _post_via(oc: Any, exit_name: str, url: str, form: bytes) -> Dict[str, Any]:
    cl = _client_cls()
    from urllib.parse import urlsplit
    u = urlsplit(url)
    port = u.port or (cl.HTTPS_PORT if u.scheme == "https" else cl.HTTP_PORT)
    circ = await cl.ClientCircuit(oc.src_ip, "human").build(oc.ordinary_path(exit_name))
    try:
        stream = await circ.open_stream(f"{u.hostname}:{port}")
        io: Any = stream
        if u.scheme == "https":
            io = cl.TLSStream(stream, oc.tls, u.hostname)
            await asyncio.wait_for(io.handshake(), 10)
        req = cl.build_request("POST", f"{u.hostname}:{port}", u.path, {"Content-Type": "application/x-www-form-urlencoded"}, form)
        resp = await cl.http_roundtrip(cl.BufferedIO(io), req)
        await io.close()
        return {"status": resp.status, "tampered": b"onionsim-evil-exit" in resp.body}
    finally:
        await circ.close()


def _exit_log() -> Path:
    return RUN_DIR / "logs" / "Exit1.log"


def human(body: Dict[str, Any]) -> Dict[str, Any]:
    secret = {"user": "alice", "password": "lab-secret"}
    mitig = [
        {"id": "https", "title": "HTTPS everywhere", "stops": "Exit reads/rewrites your traffic",
         "how": "TLS ends at the website, the exit only relays ciphertext (`--https-only` refuses plain HTTP)."},
        {"id": "opsec", "title": "Opsec guard", "stops": "You typing a password into HTTP by mistake",
         "how": "Client inspects every request before it enters a circuit (`--opsec block`)."},
        {"id": "scan", "title": "Bad-exit scanner", "stops": "A malicious exit staying in rotation",
         "how": "Fetch the same page via HTTP and HTTPS through every exit, compare hashes, blacklist the liar."},
        {"id": "onion", "title": "Use .onion services", "stops": "No exit at all",
         "how": "Traffic never leaves the network; the rendezvous point is the end, not an exit."},
    ]
    if body.get("live") is not False and network_up() and _exit_log().is_file():
        try:
            return {**asyncio.run(_human_live(secret)), "mitigations": mitig}
        except Exception as exc:  # noqa: BLE001 - fall back to the model, tell the UI why
            note = f"live run failed ({type(exc).__name__}: {exc}); showing model"
    else:
        note = "network not running; showing model (start `scripts/run_all.py --evil-exit`)"
    return {"source": "model", "note": note, "secret": secret, "mitigations": mitig,
            "http": {"exit_saw": secret, "tampered": True, "status": 401},
            "https": {"exit_saw": None, "tampered": False, "status": 200}}


async def _human_live(secret: Dict[str, str]) -> Dict[str, Any]:
    cl = _client_cls()
    log = _exit_log()
    start = log.stat().st_size
    pub = cl.load_authority_pub(None, RUN_DIR / "authority.key")
    oc = cl.OnionClient(f"{cl.CLIENT_PREFIX}38", pub)
    await oc.bootstrap()
    form = f"user={secret['user']}&password={secret['password']}".encode()
    http = await _post_via(oc, "Exit1", f"http://{WEB[0]}:9001/login", form)
    https = await _post_via(oc, "Exit1", f"https://{WEB[0]}:9443/login", form)
    await oc.shutdown()
    await asyncio.sleep(0.4)
    with log.open("rb") as fh:
        fh.seek(start)
        new = fh.read().decode("utf-8", "replace")
    seen: Optional[Dict[str, Any]] = None
    for m in _SECRET_RE.finditer(new):
        try:
            seen = eval_literal(m.group(1))  # logged with repr(); parsed safely below
        except ValueError:
            seen = None
    opaque = "opaque" in new
    return {"source": "live", "secret": secret,
            "http": {"exit_saw": (seen or {}).get("form"), "request": (seen or {}).get("request"), **http},
            "https": {"exit_saw": None, "exit_log_opaque": opaque, **https}}


def eval_literal(text: str) -> Dict[str, Any]:
    import ast
    val = ast.literal_eval(text)
    if not isinstance(val, dict):
        raise ValueError("not a dict")
    return val


# ---------------------------------------------------------------------------------------------------- 5 leak / outside-Tor apps
def _direct_get(path: str) -> Dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"http://{WEB[0]}:{WEB[1]}{path}", timeout=3) as r:
        return json.loads(r.read())


async def _tor_get(path: str) -> Dict[str, Any]:
    cl = _client_cls()
    pub = cl.load_authority_pub(None, RUN_DIR / "authority.key")
    oc = cl.OnionClient(f"{cl.CLIENT_PREFIX}37", pub)
    await oc.bootstrap()
    try:
        resp = await oc.fetch(f"http://{WEB[0]}:{WEB[1]}{path}")
        return {**json.loads(resp.body), "path": [r.nickname for r in oc.last_path]}
    finally:
        await oc.shutdown()


def leak(_: Dict[str, Any]) -> Dict[str, Any]:
    advice = [
        "Route every app through the SOCKS port (`python -m onionsim.socks`), or use a transparent proxy / VM gateway (Whonix style).",
        "Resolve DNS remotely: `--socks5-hostname`, never `--socks5` (the latter leaks the lookup).",
        "Block everything that is not Tor with a firewall kill-switch, so a crashed proxy cannot fall back to direct.",
        "Disable plugins/WebRTC, use one hardened browser profile, keep it patched (a browser exploit runs OUTSIDE the proxy).",
    ]
    if network_up():
        try:
            direct = _direct_get("/whoami")
            via = asyncio.run(_tor_get("/whoami"))
            return {"source": "live", "direct": direct, "tor": via, "advice": advice,
                    "leaked": True}
        except Exception as exc:  # noqa: BLE001
            note = f"live run failed ({type(exc).__name__}); showing model"
    else:
        note = "network not running; showing model"
    return {"source": "model", "note": note, "advice": advice, "leaked": True,
            "direct": {"peer_ip": "127.0.4.1", "note": "app bypassed Tor: server sees the real address"},
            "tor": {"peer_ip": "127.0.1.9", "path": ["R2", "R7", "Exit1"]}}


# ---------------------------------------------------------------------------------------------------- 6 opsec + fingerprint
def opsec(body: Dict[str, Any]) -> Dict[str, Any]:
    from onionsim import opsec as op
    method, url = str(body.get("method", "POST"))[:8], str(body.get("url", "http://127.0.2.1:9001/login"))[:400]
    headers = body.get("headers") if isinstance(body.get("headers"), dict) else {}
    findings = op.inspect_request(method, url, {str(k)[:60]: str(v)[:200] for k, v in headers.items()}, str(body.get("body", ""))[:2000].encode())
    return {"findings": [f.__dict__ for f in findings], "verdict": "BLOCK" if any(f.level == "critical" for f in findings) else
            ("WARN" if findings else "CLEAN")}


def fingerprint(body: Dict[str, Any]) -> Dict[str, Any]:
    import random
    from onionsim import opsec as op
    n = int(_num(body, "n", 40, 5, 200))
    rng = random.Random(int(_num(body, "seed", 7, 0, 10**6)))
    raw, uniform = op.browser_population(n, rng, False), op.browser_population(n, rng, True)
    return {"raw": op.anonymity_report(raw), "uniform": op.anonymity_report(uniform)}


# ---------------------------------------------------------------------------------------------------- 7 bad-exit scan
def badexit(body: Dict[str, Any]) -> Dict[str, Any]:
    out = RUN_DIR / "badexits.json"
    if body.get("scan") and network_up():
        from onionsim import badexit as be
        cl = _client_cls()
        pub = cl.load_authority_pub(None, RUN_DIR / "authority.key")
        report = asyncio.run(be.scan(pub))
        out.write_text(json.dumps(report, indent=2))
        be.push_dashboard(report)
        return {"source": "live", **report}
    if out.is_file():
        return {"source": "saved", **json.loads(out.read_text())}
    return {"source": "model", "probe": "/about", "bad": ["Exit1"],
            "exits": [{"nickname": "Exit1", "verdict": "TAMPERED"}, {"nickname": "Exit2", "verdict": "ok"}]}


# ---------------------------------------------------------------------------------------------------- measured (real) attacks
ANALYSIS = ROOT / "analysis"
_JOBS: Dict[str, Dict[str, Any]] = {}


def measured(body: Dict[str, Any]) -> Dict[str, Any]:
    """Reference results measured on a real OnionSim run (shipped in analysis/), re-measurable with measure_start."""
    kind = str(body.get("kind", "wf"))
    if kind not in ("wf", "timing", "partA", "pow", "arena_live"):
        raise ValueError("kind must be wf, timing, partA, pow or arena_live")
    live = ANALYSIS / {"partA": "partA.json", "arena_live": "arena_live.json"}.get(kind, f"measured_{kind}.json")
    if not live.is_file():
        return {"available": False, "kind": kind}
    return {"available": True, "kind": kind, "data": json.loads(live.read_text())}


def _run_job(job_id: str, kind: str, params: Optional[Dict[str, Any]] = None) -> None:
    job = _JOBS[job_id]

    def progress(frac: float, msg: str) -> None:
        job.update(progress=round(frac, 3), msg=msg)
    try:
        if kind == "arena_live":
            from attacker import livearena
            res = livearena.run(RUN_DIR, ANALYSIS, progress=progress, **(params or {}))
            ANALYSIS.mkdir(exist_ok=True)
            store = ANALYSIS / "arena_live.json"
            saved = json.loads(store.read_text()) if store.is_file() else {}
            saved[res["params"]["guard_mode"]] = res
            store.write_text(json.dumps(saved, indent=1))
            job.update(status="done", result=res)
            return
        if kind == "pow":
            res = _run_pow_flood(job, params or {})
            job.update(status="done", result=res)
            return
        if kind == "wf":
            from attacker import fingerprint
            res = fingerprint.live_report(str(RUN_DIR), per_class=8, progress=progress)
        else:
            from attacker import realtime
            res = realtime.measure(RUN_DIR, seconds=12.0, repeats=3, progress=progress)
        ANALYSIS.mkdir(exist_ok=True)
        (ANALYSIS / f"measured_{kind}.json").write_text(json.dumps(res, indent=1))
        job.update(status="done", result=res)
    except Exception as exc:  # noqa: BLE001
        job.update(status="error", error=f"{type(exc).__name__}: {exc}")


def _run_pow_flood(job: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    """Run attacker.hsflood in its own process (its bots burn CPU) and relay its progress."""
    import subprocess
    out, pf = ANALYSIS / "measured_pow.json", RUN_DIR / "pow_progress.json"
    ANALYSIS.mkdir(exist_ok=True)
    pf.unlink(missing_ok=True)
    argv = [sys.executable, "-m", "attacker.hsflood", "--run-dir", str(RUN_DIR), "--out", str(out), "--progress-file", str(pf),
            "--seconds", str(int(params.get("seconds", 45))), "--effort", str(int(params.get("effort", 12)))]
    proc = subprocess.Popen(argv, cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    while proc.poll() is None:
        time.sleep(1.0)
        try:
            p = json.loads(pf.read_text())
            job.update(progress=round(float(p["progress"]), 3), msg=str(p["msg"]))
        except (OSError, ValueError, KeyError):
            pass
    err = proc.stderr.read() if proc.stderr else ""
    if proc.returncode != 0:
        raise RuntimeError((err.strip().splitlines() or ["flood experiment failed"])[-1])
    return json.loads(out.read_text())


def measure_start(body: Dict[str, Any]) -> Dict[str, Any]:
    import threading
    import uuid
    kind = str(body.get("kind", "wf"))
    if kind not in ("wf", "timing", "pow"):
        raise ValueError("kind must be wf, timing or pow")
    if not network_up():
        raise ValueError("network not running: start it with `python3 scripts/demo.py` (timing also needs root + --clients 6)")
    if any(j["status"] == "running" for j in _JOBS.values()):
        raise ValueError("a measurement is already running")
    jid = uuid.uuid4().hex[:8]
    _JOBS[jid] = {"status": "running", "kind": kind, "t0": time.time()}
    if kind == "pow" and not (RUN_DIR / "onion_stats.json").is_file():
        _JOBS.pop(jid)
        raise ValueError("the onion service is not running: start the lab with the onion service (scripts/demo.py does)")
    params = {"seconds": int(_num(body, "seconds", 45, 20, 120)), "effort": int(_num(body, "effort", 12, 6, 18))} if kind == "pow" else None
    threading.Thread(target=_run_job, args=(jid, kind, params), daemon=True).start()
    return {"job": jid, "kind": kind, "eta_s": {"wf": 150, "timing": 60, "pow": 4 * (params or {}).get("seconds", 45) + 40}[kind]}


def arena_live_start(body: Dict[str, Any]) -> Dict[str, Any]:
    """Run the arena on the RUNNING network: real circuits, real path selection, attacker view from relay logs."""
    import threading
    import uuid
    if not network_up():
        raise ValueError("network is not running: start the lab first (scripts/demo.py)")
    if any(j["status"] == "running" for j in _JOBS.values()):
        raise ValueError("another live job is running")
    net = _net({"network": "live"})
    comp = body.get("compromised", [])
    names = {r.name for r in net.relays}
    if not isinstance(comp, list) or not comp or not all(isinstance(c, str) and c in names for c in comp):
        raise ValueError("compromised must be a non-empty list of relays from the live consensus")
    from attacker import arena
    budget = _num(body, "budget", 100, 10, 5000)
    if arena.cost(net, comp) > budget + 1e-6:
        raise ValueError(f"over budget: {arena.cost(net, comp):.0f} > {budget:.0f}")
    gm = str(body.get("guard_mode", "sticky"))
    params = {"compromised": comp, "users": int(_num(body, "users", 16, 2, 25)), "days": int(_num(body, "days", 15, 1, 60)),
              "circuits_per_day": int(_num(body, "circuits_per_day", 2, 1, 6)), "guard_mode": "random" if gm == "random" else "sticky",
              "hops": int(_num(body, "hops", 3, 3, 6)), "seed": int(_num(body, "seed", 1, 0, 10**6))}
    if body.get("p_corr") is not None:
        params["p_corr"] = _num(body, "p_corr", 1.0, 0, 1)
    jid = uuid.uuid4().hex[:8]
    _JOBS[jid] = {"status": "running", "kind": "arena_live", "t0": time.time(), "progress": 0.0, "msg": "bootstrapping users"}
    threading.Thread(target=_run_job, args=(jid, "arena_live", params), daemon=True).start()
    return {"job": jid, "eta_s": params["days"] * 3}


def measure_job(body: Dict[str, Any]) -> Dict[str, Any]:
    job = _JOBS.get(str(body.get("job", "")))
    if job is None:
        raise ValueError("unknown job")
    return {**job, "elapsed_s": round(time.time() - job["t0"], 1)}


# ---------------------------------------------------------------------------------------------------- Red-Team Arena
_BOARD = ANALYSIS / "arena_scores.json"
_NETS: Dict[str, Any] = {}


def _net(body: Dict[str, Any]) -> Any:
    from onionsim.netmodel import make_network
    kind = str(body.get("network", "lab"))
    if kind == "live":
        from onionsim import topology
        from onionsim.netmodel import Network, Relay
        if not network_up():
            raise ValueError("network is not running: start the lab first (scripts/demo.py)")
        cached = _NETS.get("live")
        if cached is None or time.time() - cached[0] > 15:
            rel = _livewalk().consensus(RUN_DIR)
            net = Network([Relay(r.nickname, round(r.bandwidth / 100.0, 1), "Guard" in r.flags and not r.is_exit, r.is_exit,
                                 topology.country_of(r.nickname)) for r in rel], "live")
            _NETS["live"] = cached = (time.time(), net)
        return cached[1]
    n = int(_num(body, "n_relays", 60, 12, 400))
    key = f"{kind}:{n}"
    if key not in _NETS:
        _NETS[key] = make_network(kind, n_relays=n, seed=1)
    return _NETS[key]


def arena_net(body: Dict[str, Any]) -> Dict[str, Any]:
    from attacker import arena
    net = _net(body)
    budget = _num(body, "budget", 200 if net.kind == "lab" else 100, 10, 2000)
    return {**net.describe(), "budget": budget, "greedy": arena.greedy(net, budget)}


def arena_play(body: Dict[str, Any]) -> Dict[str, Any]:
    from attacker import arena
    net = _net(body)
    comp = body.get("compromised", [])
    if not isinstance(comp, list) or not all(isinstance(c, str) for c in comp) or len(comp) > 400:
        raise ValueError("compromised must be a list of relay names")
    budget = _num(body, "budget", 200 if net.kind == "lab" else 100, 10, 2000)
    spent = arena.cost(net, comp)
    if spent > budget + 1e-6:
        raise ValueError(f"over budget: {spent:.0f} > {budget:.0f}")
    res = arena.play(net, comp, users=int(_num(body, "users", 1500, 100, 6000)), days=int(_num(body, "days", 90, 7, 365)),
                     circuits_per_day=int(_num(body, "circuits_per_day", 6, 1, 20)), guard_mode=str(body.get("guard_mode", "sticky-1")),
                     hops=int(_num(body, "hops", 3, 3, 6)), https_frac=_num(body, "https_frac", 0.3, 0, 1), p_corr=_num(body, "p_corr", 0.9, 0, 1),
                     churn=_num(body, "churn", 0.01, 0, 0.5), seed=int(_num(body, "seed", 1, 0, 10**6)))
    res["budget"] = budget
    return res


def arena_duel(body: Dict[str, Any]) -> Dict[str, Any]:
    from attacker import arena
    net = _net(body)
    return arena.duel(net, _num(body, "budget", 200 if net.kind == "lab" else 100, 10, 2000), users=1200, days=90)


def arena_submit(body: Dict[str, Any]) -> Dict[str, Any]:
    name = re.sub(r"[^A-Za-z0-9_ \-]", "", str(body.get("name", "anon")))[:16].strip() or "anon"
    res = arena_play(body)
    row = {"name": name, "network": res["network"], "budget": res["budget"], "deanonymised": round(res["deanonymised"], 4),
           "defence": f"{res['params']['guard_mode']}/{res['params']['hops']}hops/https {int(res['params']['https_frac'] * 100)}%", "t": int(time.time())}
    rows = json.loads(_BOARD.read_text()) if _BOARD.is_file() else []
    rows = sorted([*rows, row], key=lambda r: (-r["deanonymised"], r["budget"]))[:25]
    ANALYSIS.mkdir(exist_ok=True)
    _BOARD.write_text(json.dumps(rows, indent=1))
    return {"board": rows, "result": res}


def arena_board(_: Dict[str, Any]) -> Dict[str, Any]:
    return {"board": json.loads(_BOARD.read_text()) if _BOARD.is_file() else []}


# ---------------------------------------------------------------------------------------------------- Packet Walk
def _walk() -> Any:
    try:
        import walk  # dashboard dir on sys.path
    except ImportError:  # pragma: no cover
        from dashboard import walk  # type: ignore
    return walk


def _livewalk() -> Any:
    try:
        import livewalk  # dashboard dir on sys.path
    except ImportError:  # pragma: no cover
        from dashboard import livewalk  # type: ignore
    return livewalk


def walk_topology(_: Dict[str, Any]) -> Dict[str, Any]:
    """Relays in the CURRENT signed consensus, with country, bandwidth and whether they answer right now."""
    from onionsim import topology
    if not network_up():
        return {"live": False, "relays": [], "exits": []}
    rel = _livewalk().consensus(RUN_DIR)
    rows = [{"name": r.nickname, "ip": r.address, "port": r.port, "exit": r.is_exit, "guard": "Guard" in r.flags,
             "bandwidth_kbps": r.bandwidth, "country": topology.country_of(r.nickname), "up": _up((r.address, r.port))} for r in rel]
    rows.sort(key=lambda r: (r["exit"], int("".join(ch for ch in r["name"] if ch.isdigit()) or 0)))
    churn = []
    cf = RUN_DIR / "churn.jsonl"
    if cf.is_file():
        churn = [json.loads(x) for x in cf.read_text().splitlines()[-20:] if x.strip()]
    return {"live": True, "relays": [r for r in rows if not r["exit"]], "exits": [r for r in rows if r["exit"]], "churn": churn,
            "geo": os.environ.get("ONIONSIM_GEO", "off")}


def walk_live(body: Dict[str, Any]) -> Dict[str, Any]:
    import base64
    import binascii
    lw = _livewalk()
    if not network_up():
        raise ValueError("network is not running: start it with scripts/demo.py or run_all.py")
    mode = str(body.get("mode", "text"))
    data = b""
    if mode == "upload":
        try:
            data = base64.b64decode(str(body.get("data_b64", "")), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("data_b64 is not valid base64") from None
    text = body.get("text", "")
    path = body.get("path")
    if not isinstance(text, str) or not isinstance(path, list) or not all(isinstance(p, str) for p in path):
        raise ValueError("path must be a list of relay names and text a string")
    try:
        return lw.run_live_walk(RUN_DIR, path, mode, text=text, filename=str(body.get("filename", ""))[:80], data=data)
    except lw.WalkError as exc:
        raise ValueError(str(exc)) from None


def walk_paths(body: Dict[str, Any]) -> Dict[str, Any]:
    w = _walk()
    seed = body.get("seed")
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
        raise ValueError("seed must be an integer")
    return {"paths": w.candidate_paths(5, seed), "files": {k: len(v) for k, v in w.catalog().items()},
            "note": "self-test uses real onion-layer crypto; RTT and bandwidth are a model"}


def walk_start(body: Dict[str, Any]) -> Dict[str, Any]:
    import base64
    import binascii
    w = _walk()
    mode = str(body.get("mode", "text"))
    data = b""
    if mode == "upload":
        try:
            data = base64.b64decode(str(body.get("data_b64", "")), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("data_b64 is not valid base64") from None
        if len(data) > w.MAX_UPLOAD:
            data = data[:w.MAX_UPLOAD]
    text = body.get("text", "")
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    out = w.run_walk(body.get("path"), mode, text=text, filename=str(body.get("filename", ""))[:80], data=data)
    out["truncated"] = mode == "upload" and len(base64.b64decode(str(body.get("data_b64", "")))) > w.MAX_UPLOAD
    return out


ROUTES: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "status": status, "guard": guard, "wf": wf, "pow": pow_, "pow_solve": pow_solve, "human": human, "leak": leak,
    "opsec": opsec, "fingerprint": fingerprint, "badexit": badexit,
    "measured": measured, "measure_start": measure_start, "measure_job": measure_job,
    "arena_net": arena_net, "arena_play": arena_play, "arena_duel": arena_duel, "arena_submit": arena_submit, "arena_board": arena_board,
    "walk_paths": walk_paths, "walk_start": walk_start, "walk_topology": walk_topology, "walk_live": walk_live, "arena_live_start": arena_live_start,
}


def dispatch(name: str, body: Any) -> Dict[str, Any]:
    fn = ROUTES.get(name)
    if fn is None:
        raise KeyError(name)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        raise ValueError("body must be a JSON object")
    t0 = time.perf_counter()
    out = fn(body)
    out["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out
