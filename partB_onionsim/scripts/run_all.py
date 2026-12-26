#!/usr/bin/env python3
"""One-command OnionSim orchestrator (also the process supervisor used by the experiments).

Starts Directory Authority, HSDir, Web server, R1-R8, Exit1-2, (Onion server), the live
dashboard and one client process driving N burst-download clients (127.0.3.1..N).
Loopback only. Per-role logs in <run-dir>/logs, ground truth in <run-dir>/truth/clients.jsonl.

    python scripts/run_all.py --clients 10 --tmux
    python scripts/run_all.py --clients 10 --evil-exit --spy --shaping "pad=0.5,cover=50,delay=100"
    python scripts/run_all.py --clients 5 --mode onion --duration 60

Shaping reaches clients and exits through ONIONSIM_SHAPING / ONIONSIM_SHAPING_FILE
(<run-dir>/shaping.cfg is re-read live: `echo "pad=1,delay=100" > run/shaping.cfg`).
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import random
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PY = sys.executable

AUTH = ("127.0.0.10", 7000)
HSDIR = ("127.0.0.11", 7001)
from onionsim import linkem, topology  # noqa: E402

RELAYS = [(n, ip, p) for n, (ip, p) in topology.relay_table().items()]  # base plan R1-R8
EXITS = [(n, ip, p) for n, (ip, p) in topology.exit_table().items()]   # base plan Exit1-2
WEB = ("127.0.2.1", 9001, 9443)
ONION = ("127.0.2.2", 9002)
DASH = ("127.0.4.1", 8080)
MAX_CLIENTS = 40
PROBE_IP = "127.0.3.200"  # source address for readiness probes (outside the 1..40 client range)
DIRECTORY = f"{AUTH[0]}:{AUTH[1]}"


@dataclass
class Role:
    name: str
    kind: str
    argv: List[str]
    ready: List[Tuple[str, int]] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)


def port_open(ip: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


class Network:
    """Supervises one OnionSim deployment; use as a context manager."""

    def __init__(self, run_dir: Path, *, clients: int = 0, mode: str = "ordinary", scheme: str = "http",
                 shaping: str = "off", evil_exit: bool = False, spy: bool = False, dashboard: bool = True,
                 onion: Optional[bool] = None, only: Optional[Set[str]] = None, duration: float = 30.0,
                 seed: int = 1, think_mean: float = 2.0, relays: int = topology.BASE_RELAYS,
                 exits: int = topology.BASE_EXITS, geo: str = "off", churn: float = 0.0,
                 keylog: bool = True) -> None:
        if not 0 <= clients <= MAX_CLIENTS:
            raise ValueError(f"clients must be 0..{MAX_CLIENTS}")
        if mode not in ("ordinary", "onion"):
            raise ValueError("mode must be ordinary or onion")
        linkem.config(geo)  # validates
        if churn and churn < 5:
            raise ValueError("churn interval must be >= 5 s (or 0 = off)")
        self.relays = [(n, ip, p) for n, (ip, p) in topology.relay_table(relays).items()]
        self.exits = [(n, ip, p) for n, (ip, p) in topology.exit_table(exits).items()]
        self.geo, self.churn, self.keylog = geo, churn, keylog
        self.down: Dict[str, float] = {}
        self._rng = random.Random(seed)
        self.run_dir = Path(run_dir).resolve()
        self.log_dir, self.truth_dir = self.run_dir / "logs", self.run_dir / "truth"
        self.shaping_file = self.run_dir / "shaping.cfg"
        self.keylog_file = self.run_dir / "keylog.jsonl"
        self.authority_key = self.run_dir / "authority.key"
        self.cert_dir = self.run_dir / "certs"
        self.onion_file = self.run_dir / "onion_address.txt"
        self.truth_path = self.truth_dir / "clients.jsonl"
        self.clients, self.mode, self.scheme, self.shaping = clients, mode, scheme, shaping
        self.evil_exit, self.spy, self.dashboard = evil_exit, spy, dashboard
        self.with_onion = (mode == "onion") if onion is None else onion
        self.only, self.duration, self.seed, self.think_mean = only, duration, seed, think_mean
        self.procs: Dict[str, subprocess.Popen] = {}
        self.roles: Dict[str, Role] = {}
        self._fds: list = []
        self.tmux_session: Optional[str] = None

    # ---- role definitions ---------------------------------------------
    @property
    def ca_cert(self) -> Path:
        return self.cert_dir / "web.crt"

    def _mod(self, module: str, *args: str) -> List[str]:
        return [PY, "-m", f"onionsim.{module}", *args]

    def _shaping_env(self) -> Dict[str, str]:
        return {"ONIONSIM_SHAPING": self.shaping, "ONIONSIM_SHAPING_FILE": str(self.shaping_file)}

    def _roles(self) -> List[Role]:
        quiet = [] if self.dashboard else ["--no-telemetry"]
        spy = ["--spy"] if self.spy else []
        roles = [
            Role("Authority", "authority", self._mod("directory", "--host", AUTH[0], "--port", str(AUTH[1]),
                                                     "--key-file", str(self.authority_key)), [AUTH]),
            Role("HSDir", "hsdir", self._mod("hsdir", "--host", HSDIR[0], "--port", str(HSDIR[1])), [HSDIR]),
            Role("Web", "web", self._mod("webserver", "--host", WEB[0], "--http-port", str(WEB[1]),
                                         "--https-port", str(WEB[2]), "--cert-dir", str(self.cert_dir)),
                 [(WEB[0], WEB[1]), (WEB[0], WEB[2])]),
        ]
        if self.dashboard:
            roles.append(Role("Dashboard", "dashboard", [PY, str(ROOT / "dashboard" / "app.py"), "--host", DASH[0],
                                                         "--port", str(DASH[1])], [DASH],
                              {"ONIONSIM_RUN_DIR": str(self.run_dir)}))
        for name, ip, port in self.relays:
            roles.append(Role(name, "relay", self._mod("relay", "--id", name, "--directory", DIRECTORY,
                                                       "--key-dir", str(self.run_dir / "relay_keys"), *spy, *quiet), [(ip, port)]))
        for idx, (name, ip, port) in enumerate(self.exits):
            evil = ["--evil-exit"] if (self.evil_exit and idx == 0) else []
            roles.append(Role(name, "exit", self._mod("exit_relay", "--id", name, "--directory", DIRECTORY,
                                                      "--key-dir", str(self.run_dir / "relay_keys"), *spy, *evil, *quiet),
                              [(ip, port)], self._shaping_env()))
        if self.with_onion:
            roles.append(Role("Onion", "onion", self._mod("onion_service", "--directory", DIRECTORY,
                                                          "--authority-key-file", str(self.authority_key),
                                                          "--key-file", str(self.run_dir / "onion.key"),
                                                          "--address-file", str(self.onion_file),
                                                          "--pow-file", str(self.run_dir / "pow.cfg"),
                                                          "--stats-file", str(self.run_dir / "onion_stats.json"), *quiet),
                              [ONION]))
        return [r for r in roles if self.only is None or r.kind in self.only]

    def client_role(self) -> Role:
        argv = self._mod("client", "--mode", self.mode, "--clients", str(self.clients), "--duration", str(self.duration),
                         "--seed", str(self.seed), "--think-mean", str(self.think_mean), "--scheme", self.scheme,
                         "--directory", DIRECTORY, "--authority-key-file", str(self.authority_key),
                         "--truth-out", str(self.truth_path))
        if self.scheme == "https":
            argv += ["--ca-cert", str(self.ca_cert)]
        if self.mode == "onion":
            argv += ["--onion", self.onion_address()]
        return Role("Clients", "client", argv, [], self._shaping_env())

    def onion_address(self) -> str:
        return self.onion_file.read_text().strip()

    def client_argv_base(self) -> List[str]:
        """Arguments shared by single-shot clients (--once) against this network."""
        argv = ["--directory", DIRECTORY, "--authority-key-file", str(self.authority_key)]
        return argv + (["--ca-cert", str(self.ca_cert)] if self.ca_cert.exists() else [])

    # ---- lifecycle -----------------------------------------------------
    @staticmethod
    def child_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        base = {**os.environ, "PYTHONUNBUFFERED": "1",
                "PYTHONPATH": os.pathsep.join(filter(None, [str(ROOT), os.environ.get("PYTHONPATH", "")]))}
        return {**base, **(extra or {})}

    def _spawn(self, role: Role) -> None:
        fd = open(self.log_dir / f"{role.name}.log", "ab", buffering=0)
        self._fds.append(fd)
        env = {"ONIONSIM_GEO": self.geo, "ONIONSIM_KEYLOG": str(self.keylog_file) if self.keylog else "", **role.env}
        self.procs[role.name] = subprocess.Popen(role.argv, cwd=ROOT, env=self.child_env(env), stdout=fd,
                                                 stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                                 start_new_session=True)
        self.roles[role.name] = role

    def _prepare(self) -> None:
        for d in (self.log_dir, self.truth_dir, self.cert_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.shaping_file.write_text(self.shaping)
        (self.run_dir / "network.json").write_text(json.dumps({
            "relays": len(self.relays), "exits": len(self.exits), "geo": self.geo, "churn_s": self.churn, "keylog": self.keylog,
            "clients": self.clients, "evil_exit": self.evil_exit, "started": time.time()}, indent=1))

    def tail(self, name: str, lines: int = 15) -> str:
        try:
            return "\n".join((self.log_dir / f"{name}.log").read_text(errors="replace").splitlines()[-lines:])
        except OSError:
            return ""

    def wait_ready(self, roles: Sequence[Role], timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        pending = {r.name: list(r.ready) for r in roles if r.ready}
        while pending:
            for name in list(pending):
                proc = self.procs[name]
                if proc.poll() is not None:
                    raise RuntimeError(f"{name} exited with code {proc.returncode}:\n{self.tail(name)}")
                pending[name] = [ep for ep in pending[name] if not port_open(*ep)]
                if not pending[name]:
                    del pending[name]
            if pending and time.monotonic() > deadline:
                raise TimeoutError(f"not listening after {timeout:.0f}s: " + ", ".join(sorted(pending)))
            if pending:
                time.sleep(0.1)

    def wait_consensus(self, timeout: float = 30.0) -> None:
        """Block until every relay and exit is in the signed consensus."""
        from onionsim.client import fetch_consensus, load_authority_pub
        deadline = time.monotonic() + timeout
        wanted = len([r for r in self._roles() if r.kind in ("relay", "exit")])
        seen = 0
        while time.monotonic() < deadline:
            try:
                pub = load_authority_pub(None, self.authority_key)
                seen = len(asyncio.run(fetch_consensus(pub, AUTH)))
                if seen >= wanted:
                    return
            except Exception:  # authority key / directory not ready yet
                pass
            time.sleep(0.3)
        raise TimeoutError(f"consensus has {seen}/{wanted} relays after {timeout:.0f}s")

    def wait_onion(self, timeout: float = 40.0) -> None:
        """Block until the onion address exists and its descriptor can be fetched."""
        from onionsim.client import OnionClient, load_authority_pub

        async def probe() -> None:
            client = OnionClient(PROBE_IP, load_authority_pub(None, self.authority_key))
            await client.bootstrap()
            try:
                await client.get_descriptor(self.onion_address())
            finally:
                await client.shutdown()

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.onion_file.exists() and self.onion_file.read_text().strip():
                try:
                    asyncio.run(probe())
                    return
                except Exception:
                    pass
            time.sleep(0.5)
        raise TimeoutError(f"onion service not reachable after {timeout:.0f}s\n{self.tail('Onion')}")

    def start_infra(self, timeout: float = 30.0) -> None:
        self._prepare()
        roles = self._roles()
        stages = [[r for r in roles if r.kind in ("authority", "hsdir", "web", "dashboard")],
                  [r for r in roles if r.kind in ("relay", "exit")],
                  [r for r in roles if r.kind == "onion"]]
        for i, stage in enumerate(stages):
            for role in stage:
                self._spawn(role)
            self.wait_ready(stage, timeout)
            if i == 1 and stage:
                self.wait_consensus(timeout)
        if stages[2]:
            self.wait_onion()

    def start_clients(self) -> None:
        if self.clients:
            self.truth_path.unlink(missing_ok=True)
            self._spawn(self.client_role())

    def start(self) -> "Network":
        self.start_infra()
        self.start_clients()
        return self

    def wait_clients(self, timeout: float) -> bool:
        proc = self.procs.get("Clients")
        if proc is None:
            return True
        try:
            proc.wait(timeout)
            return True
        except subprocess.TimeoutExpired:
            return False

    def dead(self) -> List[str]:
        return [n for n, p in self.procs.items()
                if p.poll() is not None and self.roles[n].kind != "client" and n not in self.down]

    def churn_tick(self, now: Optional[float] = None) -> Optional[str]:
        """Relay churn: restart relays whose outage ended, then take one random relay offline.

        Like real Tor, the dead relay stays in the consensus until its descriptor expires, so clients must
        notice failed circuits and rebuild.  Events go to run/churn.jsonl."""
        now = time.monotonic() if now is None else now
        for name, until in list(self.down.items()):
            if now >= until:
                self._spawn(self.roles[name])
                del self.down[name]
                self._churn_log("up", name)
        live = [n for n, _, _ in self.relays + self.exits if n not in self.down and n in self.procs]
        if len(live) <= 4:  # keep enough relays for 3-hop circuits
            return None
        name = self._rng.choice(live)
        proc = self.procs[name]
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(5)
        self.down[name] = now + self._rng.uniform(0.4, 1.2) * self.churn
        self._churn_log("down", name)
        return name

    def _churn_log(self, event: str, name: str) -> None:
        with (self.run_dir / "churn.jsonl").open("a") as fh:
            fh.write(json.dumps({"t": time.time(), "event": event, "relay": name}) + "\n")

    def stop(self) -> None:
        if self.tmux_session and shutil.which("tmux"):
            subprocess.run(["tmux", "kill-session", "-t", self.tmux_session], capture_output=True)
        for sig, grace in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 1.0)):
            live = [p for p in self.procs.values() if p.poll() is None]
            for p in live:
                try:
                    os.killpg(p.pid, sig)
                except (ProcessLookupError, PermissionError):
                    pass
            end = time.monotonic() + grace
            while live and time.monotonic() < end:
                live = [p for p in live if p.poll() is None]
                time.sleep(0.05)
        for fd in self._fds:
            fd.close()
        self._fds.clear()
        self.procs.clear()

    def __enter__(self) -> "Network":
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()


_ONCE = re.compile(r"path=\[(?P<path>[^\]]*)\] status=(?P<status>\d+) bytes=(?P<bytes>\d+) "
                   r"ttfb=(?P<ttfb>[\d.]+)s total=(?P<total>[\d.]+)s")


def run_client_once(net: Network, url: str, *, src_index: int = 1, timeout: float = 90.0,
                    shaping: Optional[str] = None) -> dict:
    """Run `client --once` against a started network; returns parsed metrics or {"error": ...}."""
    argv = [PY, "-m", "onionsim.client", "--once", "--first-index", str(src_index), "--url", url,
            "--preview", "0", *net.client_argv_base()]
    env = net.child_env({"ONIONSIM_SHAPING": net.shaping if shaping is None else shaping})
    env.pop("ONIONSIM_SHAPING_FILE", None)
    try:
        out = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"error": f"timeout after {timeout:.0f}s"}
    m = _ONCE.search(out.stdout)
    if not m:
        return {"error": f"exit {out.returncode}: {(out.stderr or out.stdout).strip()[-300:]}"}
    return {"path": m["path"], "status": int(m["status"]), "bytes": int(m["bytes"]),
            "ttfb_ms": float(m["ttfb"]) * 1000, "total_ms": float(m["total"]) * 1000}


def build_tmux(session: str, net: Network) -> bool:
    """Create a detached tmux session with one log-tail pane per role."""
    if not shutil.which("tmux"):
        print("tmux not found; skipping role-log layout", file=sys.stderr)
        return False

    def tmux(*a: str) -> str:
        return subprocess.run(["tmux", *a], capture_output=True, text=True, check=True).stdout.strip()

    names = list(net.roles)

    def of(*kinds: str) -> List[str]:
        return [n for n in names if net.roles[n].kind in kinds]

    groups = {"infra": of("authority", "hsdir", "web", "onion", "dashboard", "client"),
              "relays": of("relay"), "exits": of("exit")}
    subprocess.run(["tmux", "kill-session", "-t", session], capture_output=True)
    created = False
    for window, members in groups.items():
        for i, name in enumerate(members):
            cmd = f"tail -n +1 -F {shlex.quote(str(net.log_dir / (name + '.log')))}"
            if not created:
                pane = tmux("new-session", "-d", "-s", session, "-n", window, "-x", "220", "-y", "55",
                            "-P", "-F", "#{pane_id}", cmd)
                tmux("set-option", "-t", session, "pane-border-status", "top")
                tmux("set-option", "-t", session, "pane-border-format", " #{pane_title} ")
                created = True
            elif i == 0:
                pane = tmux("new-window", "-t", session, "-n", window, "-P", "-F", "#{pane_id}", cmd)
            else:
                pane = tmux("split-window", "-t", f"{session}:{window}", "-P", "-F", "#{pane_id}", cmd)
                tmux("select-layout", "-t", f"{session}:{window}", "tiled")
            tmux("select-pane", "-t", pane, "-T", name)
    net.tmux_session = session
    return created


def print_summary(net: Network) -> None:
    print("\nOnionSim up (loopback only):")
    print(f"  Authority {AUTH[0]}:{AUTH[1]} | HSDir {HSDIR[0]}:{HSDIR[1]}")
    show = lambda rows: ", ".join(f"{n}={ip}:{p}" for n, ip, p in rows[:10]) + (f" ... +{len(rows) - 10} more" if len(rows) > 10 else "")  # noqa: E731
    print("  Relays    " + show(net.relays))
    print("  Exits     " + show(net.exits) + ("  (Exit1 EVIL)" if net.evil_exit else ""))
    if net.geo != "off" or net.churn:
        print(f"  Realism   geo={net.geo} churn={net.churn or 'off'}s (link delay by country, per-relay bandwidth)")
    print(f"  Web       http://{WEB[0]}:{WEB[1]}  https://{WEB[0]}:{WEB[2]}")
    if net.with_onion:
        print(f"  Onion     {ONION[0]}:{ONION[1]}  {net.onion_address()}")
    if net.dashboard:
        print(f"  Dashboard http://{DASH[0]}:{DASH[1]}")
    print(f"  Clients   {net.clients} (127.0.3.1..{net.clients}) mode={net.mode} scheme={net.scheme} shaping={net.shaping}")
    print(f"  Logs      {net.log_dir}\n  Truth     {net.truth_path}\n  Shaping   live-edit {net.shaping_file}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Start the full OnionSim network")
    ap.add_argument("--clients", type=int, default=5, help=f"0..{MAX_CLIENTS}")
    ap.add_argument("--mode", choices=("ordinary", "onion"), default="ordinary")
    ap.add_argument("--scheme", choices=("http", "https"), default="http")
    ap.add_argument("--evil-exit", action="store_true", help="Exit1 sniffs/rewrites plain HTTP")
    ap.add_argument("--spy", action="store_true", help="relays/exits log raw 512-byte cells")
    ap.add_argument("--shaping", default="off", help='e.g. "pad=0.5,cover=50,delay=100" or "off"')
    ap.add_argument("--onion", action="store_true", help="also start the onion service (implied by --mode onion)")
    ap.add_argument("--no-dashboard", action="store_true")
    ap.add_argument("--tmux", action="store_true", help="per-role log panes in tmux session 'onionlab'")
    ap.add_argument("--session", default="onionlab")
    ap.add_argument("--duration", type=float, default=3600.0, help="client burst traffic seconds")
    ap.add_argument("--think-mean", type=float, default=2.0)
    ap.add_argument("--hops", default=None, help="circuit length 3-6 or 'random' for ordinary circuits")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--run-dir", type=Path, default=ROOT / "run")
    ap.add_argument("--relays", type=int, default=topology.BASE_RELAYS, help=f"middle/guard relays 3..{topology.MAX_RELAYS}")
    ap.add_argument("--exits", type=int, default=topology.BASE_EXITS, help=f"exit relays 1..{topology.MAX_EXITS}")
    ap.add_argument("--geo", default="off", help="WAN realism: 'on' or 'on,scale=0.5,jitter=0.15' (country delays + bandwidth)")
    ap.add_argument("--churn", type=float, default=0.0, help="seconds between relay failures (0 = off)")
    ap.add_argument("--no-keylog", action="store_true", help="do not write run/keylog.jsonl (relay hop keys for lab decryption)")
    ap.add_argument("--realistic", action="store_true", help="shortcut: --relays 30 --exits 6 --geo on --churn 60")
    args = ap.parse_args(argv)
    if args.realistic:
        args.relays, args.exits, args.geo = max(args.relays, 30), max(args.exits, 6), "on" if args.geo == "off" else args.geo
        args.churn = args.churn or 60.0
    if args.hops:
        os.environ["ONIONSIM_HOPS"] = str(args.hops)

    net = Network(args.run_dir, clients=args.clients, mode=args.mode, scheme=args.scheme, shaping=args.shaping,
                  evil_exit=args.evil_exit, spy=args.spy, dashboard=not args.no_dashboard,
                  onion=True if args.onion else None, duration=args.duration, seed=args.seed,
                  think_mean=args.think_mean, relays=args.relays, exits=args.exits, geo=args.geo, churn=args.churn,
                  keylog=not args.no_keylog)

    def _terminate(*_: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _terminate)
    try:
        net.start()
        print_summary(net)
        if args.tmux and build_tmux(args.session, net) and sys.stdout.isatty():
            print(f"tmux session '{args.session}' ready; attaching (detach: Ctrl+b d; Ctrl+C here stops everything)")
            subprocess.run(["tmux", "attach", "-t", args.session])
        next_churn = time.monotonic() + net.churn if net.churn else float("inf")
        while True:
            if time.monotonic() >= next_churn:
                victim = net.churn_tick()
                if victim:
                    print(f"churn: {victim} went offline")
                next_churn = time.monotonic() + net.churn
            crashed = net.dead()
            if crashed:
                raise RuntimeError(f"role(s) died: {', '.join(crashed)}\n{net.tail(crashed[0])}")
            if args.clients and net.wait_clients(0.5):
                print("client workload finished")
                break
            if not args.clients:
                time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nstopping...")
    except (RuntimeError, TimeoutError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        net.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
