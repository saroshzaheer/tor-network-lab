#!/usr/bin/env python3
"""One command to run the whole show.

    python3 scripts/demo.py                 # network + evil exit + War Room (opens the cinematic demo)
    python3 scripts/demo.py --no-browser    # headless: just print the URL
    python3 scripts/demo.py --socks         # also start the SOCKS5 front door on 127.0.4.2:9050
    python3 scripts/demo.py --clients 10    # background traffic so the live feed is busy

Everything binds to 127.0.0.0/8.  Ctrl-C stops every process it started.
"""
from __future__ import annotations

import argparse
import contextlib
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
DASH = "http://127.0.4.1:8080"


def wait_http(url: str, timeout: float = 40.0) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    end = time.time() + timeout
    while time.time() < end:
        with contextlib.suppress(OSError, ValueError):
            if opener.open(url, timeout=1).status == 200:
                return True
        time.sleep(0.4)
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description="OnionLab one-command demo")
    ap.add_argument("--clients", type=int, default=6, help="background clients (0..40)")
    ap.add_argument("--run-dir", default="run", help="state directory (keys, logs, bad-exit list)")
    ap.add_argument("--hops", default=None, help="circuit length 3-6 or 'random' (default 3)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--no-cinematic", action="store_true", help="open the War Room without auto-playing the story")
    ap.add_argument("--socks", action="store_true", help="start the SOCKS5 front door too")
    ap.add_argument("--realistic", action="store_true", help="30 relays + 6 exits, country link delays, bandwidths, churn")
    ap.add_argument("--geo", default=None, help="link emulation only, e.g. 'on' (see run_all --geo)")
    ap.add_argument("--no-onion", action="store_true", help="do not start the onion service (card 4 live flood needs it)")
    a = ap.parse_args()

    run_dir = (ROOT / a.run_dir).resolve()
    procs: list[subprocess.Popen[bytes]] = []
    try:
        net = subprocess.Popen([PY, str(ROOT / "scripts" / "run_all.py"), "--clients", str(a.clients), "--evil-exit",
                                "--run-dir", str(run_dir), *(["--hops", a.hops] if a.hops else []), *([] if a.no_onion else ["--onion"]),
                                *(["--realistic"] if a.realistic else []), *(["--geo", a.geo] if a.geo else [])], cwd=ROOT)
        procs.append(net)
        print("starting network ...")
        if not wait_http(f"{DASH}/api/lab/status"):
            print("dashboard did not come up (is another OnionSim already running?)", file=sys.stderr)
            return 1
        deadline = time.time() + 20
        while time.time() < deadline and not (run_dir / "authority.key").is_file():
            time.sleep(0.3)
        if a.socks:
            procs.append(subprocess.Popen([PY, "-m", "onionsim.socks", "--authority-key-file", str(run_dir / "authority.key")], cwd=ROOT))
            print("SOCKS5 on 127.0.4.2:9050   (curl --socks5-hostname 127.0.4.2:9050 http://127.0.2.1:9001/whoami)")
        time.sleep(2.0)
        url = f"{DASH}/lab" + ("" if a.no_cinematic else "?cinematic=1")
        print(f"\n  WAR ROOM   {url}\n  classic    {DASH}/\n  (open it in a browser INSIDE this machine / VM; 127.x is local)\n  Ctrl-C to stop\n")
        if not a.no_browser:
            with contextlib.suppress(Exception):
                webbrowser.open(url)
        net.wait()
        return net.returncode or 0
    except KeyboardInterrupt:
        return 0
    finally:
        for p in reversed(procs):
            with contextlib.suppress(Exception):
                p.terminate()
        for p in procs:
            with contextlib.suppress(Exception):
                p.wait(timeout=8)


if __name__ == "__main__":
    raise SystemExit(main())
