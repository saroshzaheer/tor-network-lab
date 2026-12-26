#!/usr/bin/env python3
"""Anonymous Campus Whistleblower Drop Box.

Flask app bound to loopback and published through a Tor v3 onion service with x25519 client
authorization. The server only ever sees the local Tor process as its peer, which the receipt
page and the request log make visible.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, Response, jsonify, render_template_string, request
from werkzeug.utils import secure_filename

MAX_MESSAGE_CHARS = 5000
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
ALLOWED_EXT = {".txt", ".md", ".pdf", ".png", ".jpg", ".jpeg"}
RECEIPT_RE = re.compile(r"^[0-9a-f]{16}$")

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Campus Whistleblower Drop Box</title>
<style>
 body{font:16px/1.5 system-ui,sans-serif;background:#0f1419;color:#e6e6e6;margin:0}
 main{max-width:42rem;margin:3rem auto;padding:0 1rem}
 h1{font-size:1.6rem;margin-bottom:.2rem} .sub{color:#8aa0b5;margin-top:0}
 form,.card{background:#1a222c;border:1px solid #2a3644;border-radius:10px;padding:1.2rem;margin-top:1.2rem}
 textarea{width:100%;min-height:11rem;background:#0f1419;color:inherit;border:1px solid #2a3644;border-radius:6px;padding:.6rem;box-sizing:border-box}
 button{background:#7d4cdb;color:#fff;border:0;border-radius:6px;padding:.6rem 1.2rem;font-size:1rem;cursor:pointer}
 code{background:#0f1419;padding:.1rem .35rem;border-radius:4px} .err{color:#ff8080}
 small{color:#8aa0b5}
</style></head><body><main>
<h1>Campus Whistleblower Drop Box</h1>
<p class="sub">Reachable only as a Tor onion service. We do not log who you are.</p>
{% if receipt %}
 <div class="card">
  <h2>Report received</h2>
  <p>Receipt ID: <code>{{ receipt }}</code></p>
  <p>Network peer the server saw: <code>{{ peer }}</code><br>
  <small>That is the local Tor process, never your real IP address. Rendezvous circuits hide both ends.</small></p>
  <p><a href="/" style="color:#9ab">Submit another report</a></p>
 </div>
{% else %}
 {% if error %}<p class="err">{{ error }}</p>{% endif %}
 <form method="post" action="/submit" enctype="multipart/form-data">
  <label for="message"><b>Your report</b></label>
  <textarea id="message" name="message" maxlength="{{ max_chars }}" required></textarea>
  <p><label for="attachment"><b>Optional attachment</b></label><br>
  <input id="attachment" type="file" name="attachment" accept=".txt,.md,.pdf,.png,.jpg,.jpeg">
  <small>(max 2 MB; txt, md, pdf, png, jpg)</small></p>
  <button type="submit">Submit anonymously</button>
 </form>
{% endif %}
</main></body></html>"""


def create_app(data_dir: Path) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES + 64 * 1024
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    @app.after_request
    def harden_and_log(resp: Response) -> Response:
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"
        # Deliberately no query string, headers or body in the log line.
        app.logger.info("%s %s -> %s peer=%s", request.method, request.path, resp.status_code, request.remote_addr)
        return resp

    def render(status: int = 200, **ctx: object) -> Response:
        base: dict[str, object] = {"receipt": None, "error": None, "peer": None, "max_chars": MAX_MESSAGE_CHARS}
        html = render_template_string(PAGE, **{**base, **ctx})
        return Response(html, status=status, mimetype="text/html")

    @app.get("/")
    def index() -> Response:
        return render()

    @app.get("/health")
    def health() -> Response:
        return jsonify(status="ok", service="whistleblower-dropbox")

    @app.get("/receipt/<rid>")
    def receipt(rid: str) -> Response:
        if not RECEIPT_RE.match(rid) or not (data_dir / rid / "meta.json").is_file():
            return jsonify(status="unknown"), 404
        return jsonify(status="received", receipt=rid)

    @app.post("/submit")
    def submit() -> Response:
        message = (request.form.get("message") or "").strip()
        if not message:
            return render(400, error="Please write a report before submitting.")
        if len(message) > MAX_MESSAGE_CHARS:
            return render(400, error=f"Report too long (max {MAX_MESSAGE_CHARS} characters).")

        upload = request.files.get("attachment")
        att_bytes, att_ext = b"", ""
        if upload and upload.filename:
            att_ext = Path(secure_filename(upload.filename)).suffix.lower()
            if att_ext not in ALLOWED_EXT:
                return render(400, error="Attachment type not allowed.")
            att_bytes = upload.read(MAX_UPLOAD_BYTES + 1)
            if len(att_bytes) > MAX_UPLOAD_BYTES:
                return render(413, error="Attachment larger than 2 MB.")

        rid = secrets.token_hex(8)
        folder = data_dir / rid
        folder.mkdir(mode=0o700)
        (folder / "message.txt").write_text(message, encoding="utf-8")
        if att_bytes:
            (folder / f"attachment{att_ext}").write_bytes(att_bytes)
        meta = {
            "received_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "peer_seen_by_server": request.remote_addr,
            "has_attachment": bool(att_bytes),
        }
        (folder / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return render(receipt=rid, peer=request.remote_addr)

    @app.errorhandler(413)
    def too_large(_: Exception) -> Response:
        return render(413, error="Upload too large.")

    return app


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--data-dir", type=Path, default=Path(__file__).resolve().parent / "drops")
    args = ap.parse_args()
    if not (args.host.startswith("127.") or args.host == "::1"):
        print("refusing to bind to a non-loopback address", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    create_app(args.data_dir).run(host=args.host, port=args.port, threaded=True, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
