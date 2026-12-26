"""Operational-security guard: the part of anonymity that cryptography cannot do for the user.

Tor hides WHERE you are; it cannot stop you from telling the server (or the exit) WHO you are.
This module inspects an outgoing request *before* it enters a circuit and reports/blocks the usual mistakes:

  CRED_OVER_HTTP     password / token / API key sent over plain HTTP   (the evil exit reads it)
  COOKIE_OVER_HTTP   session cookie or Authorization header over plain HTTP
  REAL_IP_LEAK       X-Forwarded-For / X-Real-IP / Via headers or non-lab IP addresses in the request
  PERSONAL_DATA      e-mail address, phone number, or name/address form fields
  FINGERPRINT_HDR    distinctive User-Agent / Accept-Language (use normalize_headers)

`normalize_headers()` gives every client the same header set (Tor-Browser style) so the anonymity set is
"all clients" instead of one.  `browser_population()` / `anonymity_report()` quantify that effect.
"""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Mapping, Optional, Sequence
from urllib.parse import urlsplit

UNIFORM_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Accept-Encoding": "identity",
}
STRIP_HEADERS = {"referer", "x-forwarded-for", "x-real-ip", "via", "dnt", "forwarded", "x-client-ip", "from"}
_SECRET_FIELD = re.compile(r"(?i)(?:^|[&?\"'\s{,])(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|otp)[\"']?\s*[:=]")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"(?<!\d)(?:\+|00)?\d[\d\s().-]{8,14}\d(?!\d)")
_PERSON_FIELD = re.compile(r"(?i)(?:^|[&\"'\s{,])(first_?name|last_?name|full_?name|address|street|dob|birth(?:day|date)?|ssn)[\"']?\s*[:=]")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LEVEL_ORDER = {"info": 0, "warn": 1, "critical": 2}


class OpsecViolation(Exception):
    def __init__(self, findings: Sequence["Finding"]) -> None:
        self.findings = list(findings)
        super().__init__("; ".join(f"{f.code}: {f.message}" for f in findings))


@dataclass(frozen=True)
class Finding:
    level: str
    code: str
    message: str

    def as_dict(self) -> Dict[str, str]:
        return asdict(self)


def inspect_request(method: str, url: str, headers: Optional[Mapping[str, str]] = None,
                    body: bytes | str = b"") -> List[Finding]:
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body)
    u = urlsplit(url)
    plain = u.scheme == "http"
    blob = f"{u.query}&{text}"
    out: List[Finding] = []
    if plain and _SECRET_FIELD.search(blob):
        out.append(Finding("critical", "CRED_OVER_HTTP", "password/token in a plain-HTTP request: the exit relay can read it"))
    if plain and ("authorization" in hdrs or "cookie" in hdrs):
        out.append(Finding("critical", "COOKIE_OVER_HTTP", "session cookie / Authorization header over plain HTTP"))
    leaky = [h for h in ("x-forwarded-for", "x-real-ip", "via", "forwarded", "x-client-ip") if h in hdrs]
    if leaky:
        out.append(Finding("critical", "REAL_IP_LEAK", f"request carries identifying headers: {', '.join(leaky)}"))
    ips = {ip for ip in _IPV4.findall(blob + " ".join(hdrs.values())) if not ip.startswith("127.")}
    if ips:
        out.append(Finding("warn", "REAL_IP_LEAK", f"non-lab IP address in request: {sorted(ips)[0]}"))
    if _EMAIL.search(blob):
        out.append(Finding("warn", "PERSONAL_DATA", "e-mail address in request"))
    if _PHONE.search(text) and not text.strip().isdigit():
        out.append(Finding("warn", "PERSONAL_DATA", "phone-number-like value in request"))
    if _PERSON_FIELD.search(blob):
        out.append(Finding("warn", "PERSONAL_DATA", "name/address style form field"))
    ua, lang = hdrs.get("user-agent"), hdrs.get("accept-language")
    if (ua and ua != UNIFORM_HEADERS["User-Agent"]) or (lang and lang != UNIFORM_HEADERS["Accept-Language"]):
        out.append(Finding("info", "FINGERPRINT_HDR", "distinctive User-Agent / Accept-Language (use --uniform-headers)"))
    return out


def enforce(policy: str, findings: Sequence[Finding]) -> None:
    """policy: off | warn | block.  block raises OpsecViolation on any critical finding."""
    if policy not in ("off", "warn", "block"):
        raise ValueError("opsec policy must be off, warn or block")
    if policy == "block":
        crit = [f for f in findings if f.level == "critical"]
        if crit:
            raise OpsecViolation(crit)


def normalize_headers(headers: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Return the uniform header set; keep only harmless request-specific headers."""
    keep = {k: v for k, v in (headers or {}).items()
            if k.lower() in ("content-type", "content-length", "host", "connection")}
    return {**UNIFORM_HEADERS, **keep}


# ---------------------------------------------------------------- fingerprint population model
_UAS = [("Chrome/Win", 34), ("Chrome/Mac", 14), ("Firefox/Win", 11), ("Firefox/Linux", 6), ("Safari/Mac", 12),
        ("Safari/iOS", 10), ("Chrome/Android", 9), ("Edge/Win", 4)]
_LANGS = [("en-US", 40), ("en-GB", 10), ("de-DE", 8), ("fr-FR", 7), ("ur-PK", 9), ("hi-IN", 8), ("es-ES", 8), ("ar-SA", 5), ("ru-RU", 5)]
_SCREENS = ["1920x1080", "1366x768", "1536x864", "2560x1440", "1440x900", "390x844", "412x915", "3840x2160"]
_TZ = ["UTC+5", "UTC+0", "UTC+1", "UTC-5", "UTC-8", "UTC+5:30", "UTC+3", "UTC+8"]


def _weighted(rng: Any, table: Sequence[Any]) -> str:
    names, weights = zip(*table)
    return rng.choices(names, weights=weights, k=1)[0]


def browser_population(n: int, rng: Any, normalize: bool = False) -> List[Dict[str, str]]:
    """n synthetic browsers; with normalize=True every one presents the uniform (Tor-Browser-style) profile."""
    if normalize:
        same = {"ua": "Firefox/ESR-uniform", "lang": "en-US", "screen": "1000x900 (letterboxed)", "tz": "UTC+0",
                "fonts": "bundled-set", "canvas": "blocked"}
        return [dict(same) for _ in range(n)]
    out = []
    for _ in range(n):
        out.append({"ua": _weighted(rng, _UAS), "lang": _weighted(rng, _LANGS), "screen": rng.choice(_SCREENS),
                    "tz": rng.choice(_TZ), "fonts": f"fontset-{rng.randint(1, 14)}", "canvas": f"cv-{rng.randint(1, 26)}"})
    return out


def anonymity_report(profiles: Sequence[Mapping[str, str]]) -> Dict[str, Any]:
    n = len(profiles)
    keys = list(profiles[0]) if profiles else []
    fps = [hashlib.sha256("|".join(p[k] for k in keys).encode()).hexdigest()[:10] for p in profiles]
    counts = Counter(fps)
    per_attr = {}
    for k in keys:
        c = Counter(p[k] for p in profiles)
        per_attr[k] = max(0.0, round(-sum(v / n * math.log2(v / n) for v in c.values()), 2))
    sizes = [counts[f] for f in fps]
    ent = max(0.0, -sum(v / n * math.log2(v / n) for v in counts.values()))
    return {"n": n, "unique_fingerprints": len(counts), "fully_unique_users": sum(1 for s in sizes if s == 1),
            "median_anonymity_set": sorted(sizes)[n // 2] if n else 0, "entropy_bits": round(ent, 2),
            "max_entropy_bits": round(math.log2(n), 2) if n > 1 else 0.0, "per_attribute_bits": per_attr,
            "fingerprints": fps, "anonymity_set": sizes}
