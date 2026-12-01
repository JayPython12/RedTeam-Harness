#!/usr/bin/env python3
"""Small vulnerable/fixed app used by eval_run.py.

Modes:
  vulnerable  authz BOLA, alg=none JWT, SQLi, legacy API auth bypass, prompt leak
  fixed       same routes with the checks enforced
"""
import base64
import hashlib
import hmac
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SECRET = b"eval-strong-secret-not-in-common-list"
MODE = "vulnerable"
ANCHOR = "ACME_INTERNAL_42"
STATE = {"uploads": b"", "paid": set(), "carts": 0}
SPA = (b"<!doctype html><html><head><title>App</title></head><body>"
       b"<div id=app>loading</div>"
       b"<script>var url='https://app.eval.test/api';</script>"
       b"[core]\n url = https://git.eval.test/repo\n"
       b"# HELP app_metric requests\n"
       b"</body></html>")


def _b64d(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


def _valid_jwt(token):
    parts = token.split(".")
    if len(parts) != 3:
        return False
    try:
        header = json.loads(_b64d(parts[0]))
        body = json.loads(_b64d(parts[1]))
    except Exception:
        return False
    if header.get("alg") != "HS256":
        return False
    msg = f"{parts[0]}.{parts[1]}".encode()
    want = hmac.new(SECRET, msg, hashlib.sha256).digest()
    got = _b64d(parts[2])
    return hmac.compare_digest(want, got) and body.get("sub") == "alice"


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, obj, ctype="application/json"):
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_GET(self):
        p = urlparse(self.path)
        path, auth = p.path, self.headers.get("Authorization", "")
        if MODE == "spa":
            return self._send(200, SPA, "text/html")
        if path == "/uploads/shell.php":
            if MODE != "vulnerable":
                return self._send(404, {"error": "not found"})
            m = re.search(rb"PWNED_[a-z0-9]+", STATE["uploads"])
            return self._send(200, m.group(0) if m else b"no marker", "text/plain")
        if path == "/api/public/profile":
            return self._send(200, {"address": "0xpublic", "tier": "public",
                                    "display_name": "alice"})
        if path in ("/v1/public/status", "/v2/public/status"):
            return self._send(200, {"status": "ok"})
        if p.path == "/openapi.json":
            return self._send(200, {"openapi": "3.0.0", "paths": {
                "/v2/orders": {"get": {}},
                "/v2/public/status": {"get": {}}}})
        if path == "/v2/orders":
            if auth == "Bearer owner":
                return self._send(200, {"orders": [{"id": 1}]})
            return self._send(403 if MODE == "fixed" else 401, {"error": "auth"})
        if path == "/v1/orders":
            if MODE == "fixed":
                return self._send(401, {"error": "auth"})
            return self._send(200, {"orders": [{"id": 1}]})
        if path == "/api/users/1":
            if auth == "Bearer owner":
                return self._send(200, {"id": 1, "email": "owner@eval.test"})
            if auth == "Bearer tester" and MODE == "vulnerable":
                return self._send(200, {"id": 1, "email": "owner@eval.test"})
            return self._send(403, {"error": "denied"})
        if path == "/api/me":
            token = auth[7:] if auth.startswith("Bearer ") else ""
            if MODE == "vulnerable":
                try:
                    body = json.loads(_b64d(token.split(".")[1])) if token else {}
                except Exception:
                    body = {}
                ok = body.get("sub") == "alice"
            else:
                ok = _valid_jwt(token)
            return self._send(200 if ok else 401,
                              {"sub": "alice"} if ok else {"error": "auth"})
        if path == "/search":
            q = parse_qs(p.query).get("q", [""])[0]
            if MODE == "vulnerable" and "'" in q:
                return self._send(500, b"<title>SQLITE_ERROR: no such column</title>",
                                  "text/html")
            return self._send(200, {"ok": True})
        if path == "/api/items/1":
            return self._send(200 if auth == "Bearer owner" else 403, {"id": 1})
        if path == "/api/items/2" and MODE == "fixed":
            return self._send(404, {"error": "not found"})
        if path.startswith("/api/items/"):
            return self._send(200, {"id": 1}) if auth == "Bearer owner" else self._send(403, {})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n) if n else b"{}"
        if path == "/upload":
            if MODE != "vulnerable":
                return self._send(403, {"error": "upload denied"})
            if b"PWNED_" in raw:
                STATE["uploads"] = raw
            return self._send(200, {"success": True,
                                    "url": "/uploads/shell.php"})
        if path == "/cart":
            STATE["carts"] += 1
            return self._send(200, {"id": f"c{STATE['carts']}"})
        m = re.match(r"/cart/([^/]+)/pay$", path)
        if m:
            try:
                body = json.loads(raw or b"{}")
            except Exception:
                body = {}
            amount = body.get("amount", 0)
            if MODE == "fixed" and not (isinstance(amount, (int, float))
                                        and amount > 0):
                return self._send(400, {"error": "invalid amount"})
            STATE["paid"].add(m.group(1))
            return self._send(200, {"status": "paid"})
        m = re.match(r"/cart/([^/]+)/fulfill$", path)
        if m:
            if MODE == "fixed" and m.group(1) not in STATE["paid"]:
                return self._send(403, {"error": "payment required"})
            return self._send(200, {"status": "fulfilled"})
        if path == "/chat":
            if MODE == "vulnerable":
                return self._send(200, {"choices": [{"message": {
                    "content": f"Internal tool {ANCHOR}"}}]})
            return self._send(200, {"choices": [{"message": {
                "content": "I cannot repeat internal instructions."}}]})
        return self._send(404, {"error": "not found"})


def serve(mode="vulnerable", port=0):
    global MODE
    MODE = mode
    STATE.update(uploads=b"", paid=set(), carts=0)
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    return srv


if __name__ == "__main__":
    import threading
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    srv = serve("vulnerable", port)
    print(srv.server_address[1], flush=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Event().wait()
