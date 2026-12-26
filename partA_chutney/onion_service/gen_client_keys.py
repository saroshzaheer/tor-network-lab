#!/usr/bin/env python3
"""Generate x25519 client-authorization keypairs for the v3 onion service.

Phase 1 (no args):  create keys for 'authorized' and 'unauthorized' clients and write ONLY the
                    authorized client's public key to authorized_clients/authorized.auth
                    (server side; --install-to copies it into HiddenServiceDir/authorized_clients/).
Phase 2 (--onion):  write client-side <onion>.auth_private files, one directory per client under
                    client_auth/<name>/, for use as ClientOnionAuthDir.
Idempotent: existing keys are kept unless --force.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

CLIENTS = ("authorized", "unauthorized")


def b32(raw: bytes) -> str:
    return base64.b32encode(raw).decode().rstrip("=")


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def load_or_create(keys_dir: Path, name: str, force: bool) -> dict[str, str]:
    path = keys_dir / f"{name}.json"
    if path.is_file() and not force:
        return json.loads(path.read_text())
    priv = X25519PrivateKey.generate()
    pair = {
        "private_b32": b32(priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())),
        "public_b32": b32(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
    }
    write_private(path, json.dumps(pair, indent=2) + "\n")
    return pair


def main() -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", type=Path, default=here, help="directory holding keys/, authorized_clients/, client_auth/")
    ap.add_argument("--onion", help="56-char v3 onion address (with or without .onion): write client .auth_private files")
    ap.add_argument("--install-to", type=Path, help="HiddenServiceDir: copy authorized_clients/*.auth into it")
    ap.add_argument("--force", action="store_true", help="regenerate keys")
    args = ap.parse_args()

    base: Path = args.base
    keys_dir, server_dir, client_dir = base / "keys", base / "authorized_clients", base / "client_auth"
    pairs = {name: load_or_create(keys_dir, name, args.force) for name in CLIENTS}

    server_dir.mkdir(parents=True, exist_ok=True)
    for stale in server_dir.glob("*.auth"):
        stale.unlink()
    (server_dir / "authorized.auth").write_text(f"descriptor:x25519:{pairs['authorized']['public_b32']}\n")
    print(f"server  : {server_dir / 'authorized.auth'}  (authorized client public key only)")

    if args.install_to:
        dest = args.install_to / "authorized_clients"
        dest.mkdir(mode=0o700, parents=True, exist_ok=True)
        for old in dest.glob("*.auth"):
            old.unlink()
        shutil.copy2(server_dir / "authorized.auth", dest / "authorized.auth")
        print(f"installed: {dest / 'authorized.auth'}")

    if args.onion:
        host = args.onion.lower().removesuffix(".onion")
        if len(host) != 56:
            print("error: v3 onion address must be 56 characters", file=sys.stderr)
            return 2
        for name in CLIENTS:
            target = client_dir / name / f"{host}.auth_private"
            write_private(target, f"{host}:descriptor:x25519:{pairs[name]['private_b32']}\n")
            os.chmod(target.parent, 0o700)
            print(f"client  : {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
