#!/usr/bin/env python3
"""Behavioural tests for modules/oauth_flow.py."""
import contextlib
import importlib
import io
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, urlencode

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.oauth_flow as O  # noqa: E402
importlib.reload(O)

captured = []
O.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "fixed"
REDIRECT = ""
STATE = {"challenge": None}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, headers=None, body=b""):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        redirect = (qs.get("redirect_uri") or [""])[0]
        state = (qs.get("state") or [None])[0]
        challenge = (qs.get("code_challenge") or [None])[0]

        if MODE == "fixed":
            if redirect != REDIRECT or not state:
                self._send(400, body=b"bad request")
                return
        STATE["challenge"] = challenge
        loc = f"{redirect}?code=C1" + (f"&state={state}" if state else "")
        self._send(302, headers={"Location": loc})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = parse_qs(self.rfile.read(n).decode())
        if MODE == "fixed" and STATE["challenge"]:
            if "code_verifier" not in body:
                self._send(400, body=b"pkce required")
                return
        self._send(200, headers={"Content-Type": "application/json"},
                   body=b'{"access_token":"tok","token_type":"Bearer"}')


def run_case(name, mode, check):
    global MODE, REDIRECT
    MODE = mode
    captured.clear()
    STATE["challenge"] = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    REDIRECT = f"http://127.0.0.1:{srv.server_address[1]}/callback"
    cfg = {"confirm": True, "client_id": "demo", "redirect_uri": REDIRECT,
           "scope": "openid", "attacker": "evil.example",
           "allow_state_change": True}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            O.run([f"http://127.0.0.1:{srv.server_address[1]}"], oauth=path)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("fixed: exact redirect, state, PKCE enforced -> 0", "fixed",
                 lambda c: len(c) == 0),
        run_case("vuln: redirect_uri bypass + no state + PKCE -> findings",
                 "vulnerable",
                 lambda c: any(s == "CRITICAL" and "redirect_uri" in t
                               for s, t, _ in c)
                 and any("state" in t.lower() for s, t, _ in c)
                 and any("PKCE" in t for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
