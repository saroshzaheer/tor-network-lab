"""Lab key log (the OnionSim equivalent of SSLKEYLOGFILE).

When ``ONIONSIM_KEYLOG`` names a file, every relay appends one JSON line per circuit it creates (its hop keys
and the inbound circuit ID) and per EXTEND (which outbound circuit ID it chose on which link).  With these lines
a capture of ``lo`` can be decrypted exactly as each relay saw it.  This exists for teaching only; real Tor never
exports keys.  run_all enables it unless ``--no-keylog`` is given.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

_LOCK = threading.Lock()


def path() -> Optional[Path]:
    raw = os.environ.get("ONIONSIM_KEYLOG", "").strip()
    return Path(raw) if raw else None


def write(record: Dict[str, Any]) -> None:
    p = path()
    if p is None:
        return
    line = json.dumps({"t": time.time(), **record}, separators=(",", ":")) + "\n"
    with _LOCK:
        fd = os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode())
        finally:
            os.close(fd)


def keys_dict(keys: Any) -> Dict[str, str]:
    return {k: getattr(keys, k).hex() for k in ("kf", "kb", "ivf", "ivb", "df", "db")}


def read(p: Path, since: float = 0.0) -> Iterator[Dict[str, Any]]:
    try:
        with p.open() as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("t", 0) >= since:
                    yield rec
    except OSError:
        return


Index = Tuple[Dict[Tuple[str, str, int], Dict[str, Any]], Dict[Tuple[str, str, int], Dict[str, Any]]]


def index(p: Path, since: float = 0.0) -> Index:
    creates: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    extends: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    for r in read(p, since):
        key = (r.get("relay_ip"), r.get("prev"), r.get("in_id"))
        if r.get("ev") == "create":
            creates[key] = r
        elif r.get("ev") == "extend":
            extends[key] = r
    return creates, extends


def chain(p: "Path | Index", first_relay_ip: str, client_ip: str, circ_id: int, since: float = 0.0) -> List[Dict[str, Any]]:
    """Follow one circuit through the key log: [{relay, ip, prev, in_id, keys, out_id, next}, ...]."""
    creates, extends = index(p, since) if isinstance(p, Path) else p
    hops: List[Dict[str, Any]] = []
    ip, prev, cid = first_relay_ip, client_ip, circ_id
    while (ip, prev, cid) in creates and len(hops) < 8:
        c = creates[(ip, prev, cid)]
        hop = {"relay": c["relay"], "ip": ip, "port": c.get("relay_port"), "prev": prev, "in_id": cid, "keys": c["keys"]}
        ext = extends.get((ip, prev, cid))
        if ext:
            hop.update(out_id=ext["out_id"], next=ext["next"])
        hops.append(hop)
        if not ext:
            break
        ip, prev, cid = ext["next"], c["relay_ip"], ext["out_id"]
    return hops
