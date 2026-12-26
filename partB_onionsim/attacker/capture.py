"""Attacker capture: packet timestamps and byte volumes at two observation points.

Capture Point A: client <-> guard links (127.0.3.x <-> any relay)   -> flow key = client IP
Capture Point B: exit <-> web-server link (any exit <-> 127.0.2.1:9001/9443)
                 -> flow key = "exit_ip:exit_ephemeral_port" (one TCP connection)

Both points are observed through ONE AF_PACKET socket on ``lo`` using kernel
SO_TIMESTAMPNS stamps, i.e. a single shared clock. Offline classic-pcap input
(tcpdump -w) is supported with the same classifier. Needs CAP_NET_RAW (root)
for live capture. Only metadata (time, size, direction) is used by the attacker;
payload bytes feed the visibility statistics (Experiment 1/5) only.

CLI:
    python -m attacker.capture live --duration 60 --out cap.json.gz
    python -m attacker.capture pcap trace.pcap --out cap.json.gz
"""
from __future__ import annotations

import argparse
import collections
import gzip
import json
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Deque, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from onionsim import topology  # noqa: E402

POINT_A, POINT_B = "A", "B"
DOWN, UP = "d", "u"
SERVER_IP = "127.0.2.1"
ONION_IP = "127.0.2.2"
SERVER_PORTS = (9001, 9443)
EXIT_IPS = tuple(ip for ip, _ in topology.ALL_EXITS.values())  # Exit1-2 base plan + Exit3-12 scale-out

_SO_TIMESTAMPNS = 35  # Linux SO_TIMESTAMPNS == SCM_TIMESTAMPNS
_ETH_P_IP = 0x0800


class Packet(NamedTuple):
    t_ns: int
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    payload: bytes


class Event(NamedTuple):
    t_ns: int
    point: str
    key: str
    direction: str
    nbytes: int


# ---------------------------------------------------------------- parsing
def parse_frame(frame: bytes, linktype: int = 1) -> Optional[Tuple[str, int, str, int, int, bytes]]:
    """Return (src, sport, dst, dport, seq, payload) for an IPv4/TCP frame, else None."""
    if linktype == 1:
        off, proto = 14, frame[12:14]
    elif linktype == 113:  # Linux cooked capture
        off, proto = 16, frame[14:16]
    elif linktype in (101, 12):  # raw IP
        off, proto = 0, b"\x08\x00"
    else:
        return None
    if proto != b"\x08\x00" or len(frame) < off + 20 or frame[off] >> 4 != 4:
        return None
    ihl = (frame[off] & 0x0F) * 4
    if frame[off + 9] != 6:
        return None
    total = struct.unpack_from(">H", frame, off + 2)[0] or (len(frame) - off)
    tcp = off + ihl
    if len(frame) < tcp + 20:
        return None
    sport, dport, seq = struct.unpack_from(">HHI", frame, tcp)
    data_off = tcp + (frame[tcp + 12] >> 4) * 4
    payload = frame[data_off:off + total]
    return socket.inet_ntoa(frame[off + 12:off + 16]), sport, socket.inet_ntoa(frame[off + 16:off + 20]), dport, seq, payload


def iter_pcap(path: Path) -> Iterator[Packet]:
    """Yield TCP packets from a classic libpcap file (convert pcapng with `editcap -F pcap`)."""
    with open(path, "rb") as fh:
        magic = fh.read(4)
        formats = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
                   b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
        if magic not in formats:
            raise ValueError(f"{path}: not a classic pcap file (pcapng? convert with: editcap -F pcap in out)")
        endian, unit = formats[magic]
        header = fh.read(20)
        linktype = struct.unpack(endian + "I", header[16:20])[0]
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                return
            sec, frac, caplen, _ = struct.unpack(endian + "IIII", rec)
            frame = fh.read(caplen)
            parsed = parse_frame(frame, linktype)
            if parsed:
                yield Packet(sec * 1_000_000_000 + frac * unit, *parsed)


# ---------------------------------------------------------- classification
def _is_client(ip: str) -> bool:
    return ip.startswith("127.0.3.")


def _is_relay(ip: str) -> bool:
    return topology.is_relay_ip(ip) or topology.is_exit_ip(ip)


def classify(p: Packet) -> Optional[Tuple[str, Optional[str], str, str]]:
    """Return (link, point, flow_key, direction) or None for unrelated traffic."""
    if _is_client(p.src) and _is_relay(p.dst):
        return "client-guard", POINT_A, p.src, UP
    if _is_relay(p.src) and _is_client(p.dst):
        return "client-guard", POINT_A, p.dst, DOWN
    if _is_relay(p.src) and _is_relay(p.dst):
        return "relay-relay", None, f"{p.src}>{p.dst}", UP
    if p.src == SERVER_IP and p.sport in SERVER_PORTS and p.dst in EXIT_IPS:
        return "exit-server", POINT_B, f"{p.dst}:{p.dport}", DOWN
    if p.dst == SERVER_IP and p.dport in SERVER_PORTS and p.src in EXIT_IPS:
        return "exit-server", POINT_B, f"{p.src}:{p.sport}", UP
    if ONION_IP in (p.src, p.dst) and (_is_relay(p.src) or _is_relay(p.dst)):
        return "relay-onion", None, f"{p.src}>{p.dst}", UP
    return None


@dataclass
class LinkStats:
    """Per-link visibility summary: what an observer on this link can read."""

    endpoints: Set[str] = field(default_factory=set)
    packets: int = 0
    payload_packets: int = 0
    bytes: int = 0
    plain_http: int = 0
    tls_records: int = 0
    framed_cells: int = 0
    needle_hits: Dict[str, int] = field(default_factory=dict)
    sample_hex: str = ""

    def to_dict(self) -> dict:
        ratio = self.framed_cells / self.payload_packets if self.payload_packets else 0.0
        return {"endpoints": sorted(self.endpoints), "packets": self.packets,
                "payload_packets": self.payload_packets, "bytes": self.bytes,
                "plain_http_packets": self.plain_http, "tls_record_packets": self.tls_records,
                "cell_framed_ratio": round(ratio, 4), "needle_hits": self.needle_hits,
                "sample_hex": self.sample_hex}


class Collector:
    """Classifies packets into Events and per-link visibility statistics."""

    def __init__(self, needles: Sequence[bytes] = ()) -> None:
        self.events: List[Event] = []
        self.links: Dict[str, LinkStats] = {}
        self.needles = [bytes(n) for n in needles]
        self._seen: Set[tuple] = set()
        self._order: Deque[tuple] = collections.deque(maxlen=8192)

    def _duplicate(self, p: Packet) -> bool:
        key = (p.src, p.sport, p.dport, p.seq, len(p.payload))
        if key in self._seen:
            return True
        if len(self._order) == self._order.maxlen:
            self._seen.discard(self._order[0])
        self._order.append(key)
        self._seen.add(key)
        return False

    def feed(self, p: Packet) -> None:
        info = classify(p)
        if info is None:
            return
        link, point, key, direction = info
        n = len(p.payload)
        if n and self._duplicate(p):  # AF_PACKET may deliver loopback frames twice
            return
        st = self.links.setdefault(link, LinkStats())
        st.endpoints.update((p.src, p.dst))
        st.packets += 1
        if n == 0:
            return
        st.payload_packets += 1
        st.bytes += n
        head = p.payload[:512]
        if head.startswith((b"GET ", b"POST ", b"HEAD ", b"HTTP/1.")) or b" HTTP/1." in head:
            st.plain_http += 1
        if p.payload[:2] in (b"\x16\x03", b"\x17\x03"):
            st.tls_records += 1
        if n % 512 == 0 and p.payload[4] in (1, 2, 3, 4):
            st.framed_cells += 1
        for needle in self.needles:
            if needle in p.payload:
                name = needle.decode("latin-1")
                st.needle_hits[name] = st.needle_hits.get(name, 0) + 1
        if not st.sample_hex:
            st.sample_hex = p.payload[:16].hex()
        if point:
            self.events.append(Event(p.t_ns, point, key, direction, n))

    # ---- persistence ---------------------------------------------------
    def to_dict(self) -> dict:
        return {"version": 1, "events": [list(e) for e in self.events],
                "links": {k: v.to_dict() for k, v in self.links.items()}}

    def save(self, path: Path) -> None:
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "wt") as fh:
            json.dump(self.to_dict(), fh, separators=(",", ":"))

    @classmethod
    def load(cls, path: Path) -> "Collector":
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "rt") as fh:
            data = json.load(fh)
        col = cls()
        col.events = [Event(*e) for e in data["events"]]
        for name, d in data.get("links", {}).items():
            col.links[name] = LinkStats(set(d["endpoints"]), d["packets"], d["payload_packets"], d["bytes"],
                                        d["plain_http_packets"], d["tls_record_packets"],
                                        round(d["cell_framed_ratio"] * d["payload_packets"]),
                                        d["needle_hits"], d["sample_hex"])
        return col

    @classmethod
    def from_pcap(cls, path: Path, needles: Sequence[bytes] = ()) -> "Collector":
        col = cls(needles)
        for pkt in iter_pcap(path):
            col.feed(pkt)
        return col


class LiveCapture(Collector):
    """Live sniffer on one AF_PACKET socket: both capture points share kernel timestamps."""

    def __init__(self, iface: str = "lo", needles: Sequence[bytes] = ()) -> None:
        super().__init__(needles)
        self.iface = iface
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._sock: Optional[socket.socket] = None
        self.dropped_errors = 0

    def start(self) -> "LiveCapture":
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(_ETH_P_IP))
        except PermissionError as exc:
            raise PermissionError("raw capture needs CAP_NET_RAW: run as root (sudo) or "
                                  "`setcap cap_net_raw+ep $(readlink -f $(which python3))`") from exc
        sock.bind((self.iface, 0))
        sock.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024 * 1024)
        sock.settimeout(0.2)
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="onionsim-capture", daemon=True)
        self._thread.start()
        return self

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, anc, _flags, _addr = self._sock.recvmsg(65535, 256)
            except socket.timeout:
                continue
            except OSError:
                break
            t_ns = time.time_ns()
            for level, typ, raw in anc:
                if level == socket.SOL_SOCKET and typ == _SO_TIMESTAMPNS and len(raw) >= 16:
                    sec, nsec = struct.unpack("@qq", raw[:16])
                    t_ns = sec * 1_000_000_000 + nsec
            parsed = parse_frame(data, 1)
            if parsed:
                self.feed(Packet(t_ns, *parsed))

    def stop(self) -> "LiveCapture":
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2.0)
        if self._sock:
            self._sock.close()
        self._sock = None
        return self


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="OnionSim attacker capture (points A and B)")
    sub = ap.add_subparsers(dest="mode", required=True)
    live = sub.add_parser("live", help="sniff the loopback interface")
    live.add_argument("--iface", default="lo")
    live.add_argument("--duration", type=float, default=60.0)
    off = sub.add_parser("pcap", help="classify an existing classic pcap")
    off.add_argument("pcap", type=Path)
    for p in (live, off):
        p.add_argument("--out", type=Path, required=True)
        p.add_argument("--needle", action="append", default=[], help="plaintext marker to search for")
    args = ap.parse_args(argv)
    needles = [n.encode() for n in args.needle]
    try:
        if args.mode == "live":
            cap = LiveCapture(args.iface, needles).start()
            print(f"capturing on {args.iface} for {args.duration:.0f}s (Ctrl+C to stop early)", file=sys.stderr)
            try:
                time.sleep(args.duration)
            except KeyboardInterrupt:
                pass
            cap.stop()
        else:
            cap = Collector.from_pcap(args.pcap, needles)
    except (PermissionError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    cap.save(args.out)
    a = sum(1 for e in cap.events if e.point == POINT_A)
    b = sum(1 for e in cap.events if e.point == POINT_B)
    print(f"saved {args.out}: {a} events at A, {b} events at B")
    return 0


if __name__ == "__main__":
    sys.exit(main())
