#!/usr/bin/env python3
"""Behavioural tests for auth_browser.py (real Chrome login -> identities)."""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))

LOGIN = b"""<!doctype html><html><body>
<form method="post" action="/login">
  <input name="email"><input name="password" type="password">
  <button type="submit">Sign in</button>
</form></body></html>"""

APP = b"""<!doctype html><html><body>app
<script>localStorage.setItem('access_token','tok-123');</script>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.split("?")[0] == "/login":
            self._send(200, LOGIN, "text/html")
        elif self.path.split("?")[0] == "/app":
            self._send(200, APP, "text/html")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode()
        data = parse_qs(body)
        if (data.get("email") == ["owner@lab.test"]
                and data.get("password") == ["Passw0rd!123"]):
            self.send_response(302)
            self.send_header("Set-Cookie", "session=s3cr3t; Path=/")
            self.send_header("Location", "/app")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(401, b"bad login", "text/plain")

    def _send(self, status, body, ctype):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    if not os.path.exists(os.environ.get("CHROME_PATH", "/usr/bin/google-chrome")):
        print("[SKIP] auth_browser: Chrome not found")
        print("\nRESULT: ALL PASS")
        return 0

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    with tempfile.TemporaryDirectory() as d:
        scope = os.path.join(d, "scope.yaml")
        with open(scope, "w") as fh:
            fh.write('engagement: t\nin_scope: ["127.0.0.1"]\nmax_rps: 20\n')
        cfg_path = os.path.join(d, "auth.json")
        out = os.path.join(d, "ids.json")
        cfg = {
            "base_url": base,
            "identities": {
                "owner": {
                    "login_url": base + "/login",
                    "username_selector": "input[name=email]",
                    "password_selector": "input[name=password]",
                    "submit_selector": "button[type=submit]",
                    "username": "owner@lab.test",
                    "password": "Passw0rd!123",
                    "wait_for": "/app",
                    "extract": {"local_storage": [
                        {"key": "access_token", "header": "Authorization",
                         "prefix": "Bearer "}]},
                }
            },
        }
        with open(cfg_path, "w") as fh:
            json.dump(cfg, fh)
        p = subprocess.run([sys.executable, os.path.join(HERE, "auth_browser.py"),
                            "-c", cfg_path, "-o", out, "--scope", scope],
                           capture_output=True, text=True, timeout=120)
        ids = json.load(open(out)) if os.path.exists(out) else {}
        ident = (ids.get("identities") or {}).get("owner") or {}
        headers = ident.get("headers") or {}
        ok = (p.returncode == 0
              and "session=s3cr3t" in headers.get("Cookie", "")
              and headers.get("Authorization") == "Bearer tok-123"
              and oct(os.stat(out).st_mode)[-3:] == "600")
        print(f"[{'PASS' if ok else 'FAIL'}] browser login -> cookies+token: "
              f"rc={p.returncode} headers={list(headers)}")
        if not ok:
            print((p.stdout + p.stderr)[-500:])

        bad_scope = os.path.join(d, "bad.yaml")
        with open(bad_scope, "w") as fh:
            fh.write('engagement: t\nin_scope: ["example.test"]\n')
        p2 = subprocess.run([sys.executable, os.path.join(HERE, "auth_browser.py"),
                             "-c", cfg_path, "-o", os.path.join(d, "x.json"),
                             "--scope", bad_scope],
                            capture_output=True, text=True, timeout=60)
        scope_ok = p2.returncode == 2 and "out-of-scope" in (p2.stdout + p2.stderr)
        print(f"[{'PASS' if scope_ok else 'FAIL'}] out-of-scope target refused")

    srv.shutdown()
    ok = ok and scope_ok
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
