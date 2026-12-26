"""Bad-exit scanner (the idea behind Tor's `exitmap`): catch exits that tamper with plain HTTP.

For every exit in the signed consensus: build Guard -> Middle -> THAT exit, fetch the same static page once over
plain HTTP and once over HTTPS (TLS cannot be rewritten by the exit) and compare SHA-256 of the bodies.
A mismatch means the exit modified the HTTP response.  Findings are written to a JSON file that clients
honour (`ONIONSIM_BADEXIT_FILE` / OnionClient(badexit_file=...)) and optionally pushed to the dashboard.

    python -m onionsim.badexit --authority-key-file run/authority.key --out run/badexits.json
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .client import (CLIENT_PREFIX, BufferedIO, ClientCircuit, ClientError, OnionClient, TLSStream, build_request,
                     http_roundtrip, load_authority_pub)
from .directory import DIR_HOST, DIR_PORT
from .relay import parse_hostport
from .webserver import HTTP_PORT, HTTPS_PORT, WEB_HOST

PROBE_PATH = "/about"
DASH_ID = {"Exit1": "X1", "Exit2": "X2"}


async def _fetch(circ: ClientCircuit, tls: Any, https: bool) -> bytes:
    port = HTTPS_PORT if https else HTTP_PORT
    stream = await circ.open_stream(f"{WEB_HOST}:{port}")
    io: Any = stream
    try:
        if https:
            io = TLSStream(stream, tls, WEB_HOST)
            await asyncio.wait_for(io.handshake(), 10)
        resp = await http_roundtrip(BufferedIO(io), build_request("GET", f"{WEB_HOST}:{port}", PROBE_PATH))
        return resp.body
    finally:
        with contextlib.suppress(Exception):
            await io.close()


async def scan(authority_pub: bytes, directory=(DIR_HOST, DIR_PORT), src_index: int = 38,
               ca_cert: Optional[Path] = None) -> Dict[str, Any]:
    oc = OnionClient(f"{CLIENT_PREFIX}{src_index}", authority_pub, directory=directory, ca_cert=ca_cert,
                     badexit_file=None)
    await oc.bootstrap()
    results: List[Dict[str, Any]] = []
    for exit_ in sorted((r for r in oc.relays if r.is_exit), key=lambda r: r.nickname):
        rec: Dict[str, Any] = {"nickname": exit_.nickname, "endpoint": exit_.endpoint}
        circ: Optional[ClientCircuit] = None
        try:
            circ = await ClientCircuit(oc.src_ip, "scan").build(oc.ordinary_path(exit_.nickname))
            http_body, tls_body = await _fetch(circ, oc.tls, False), await _fetch(circ, oc.tls, True)
            rec.update(http_sha=hashlib.sha256(http_body).hexdigest()[:16], https_sha=hashlib.sha256(tls_body).hexdigest()[:16],
                       http_bytes=len(http_body), https_bytes=len(tls_body))
            rec["verdict"] = "ok" if http_body == tls_body else "TAMPERED"
        except (ClientError, OSError, asyncio.TimeoutError) as exc:
            rec.update(verdict="error", error=repr(exc))
        finally:
            if circ is not None:
                with contextlib.suppress(Exception):
                    await circ.close()
        results.append(rec)
    await oc.shutdown()
    return {"probe": PROBE_PATH, "exits": results, "bad": [r["nickname"] for r in results if r["verdict"] == "TAMPERED"]}


def push_dashboard(report: Dict[str, Any], base: str = "http://127.0.4.1:8080") -> None:
    for r in report["exits"]:
        if r["verdict"] != "TAMPERED":
            continue
        ev = {"type": "alert", "kind": "evil_exit", "proto": "http", "node": DASH_ID.get(r["nickname"], ""),
              "detail": f"bad-exit scanner: {r['nickname']} changed {PROBE_PATH} over HTTP "
                        f"({r['http_bytes']} B vs {r['https_bytes']} B over HTTPS) -> blacklisted"}
        req = urllib.request.Request(base + "/ingest", json.dumps(ev).encode(), {"Content-Type": "application/json"})
        with contextlib.suppress(Exception):
            urllib.request.urlopen(req, timeout=2).read()


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Bad-exit scanner")
    ap.add_argument("--authority-pub")
    ap.add_argument("--authority-key-file", type=Path)
    ap.add_argument("--directory", type=parse_hostport, default=(DIR_HOST, DIR_PORT))
    ap.add_argument("--ca-cert", type=Path)
    ap.add_argument("--out", type=Path, default=Path("run/badexits.json"))
    ap.add_argument("--dashboard", action="store_true", help="push alerts to the live dashboard")
    a = ap.parse_args(argv)
    pub = load_authority_pub(a.authority_pub, a.authority_key_file)
    report = asyncio.run(scan(pub, a.directory, ca_cert=a.ca_cert))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(report, indent=2))
    if a.dashboard:
        push_dashboard(report)
    for r in report["exits"]:
        print(f"{r['nickname']:6s} {r['verdict']:9s} http={r.get('http_sha', '-')} https={r.get('https_sha', '-')}")
    print(f"bad exits: {report['bad'] or 'none'}  ->  {a.out}")
    return 1 if report["bad"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
