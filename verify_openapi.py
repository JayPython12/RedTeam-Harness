#!/usr/bin/env python3
"""Behavioural tests for modules/openapi_drive.py."""
import contextlib
import importlib
import io
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.openapi_drive as O  # noqa: E402
importlib.reload(O)

captured = []
O.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "fixed"
DATA = {"orders": [{"id": "1", "owner": "alice"}]}
SPEC = {
    "openapi": "3.1.0",
    "paths": {
        "/api/orders/{id}": {
            "get": {
                "security": [{"bearer": []}],
                "parameters": [{"name": "id", "in": "path", "required": True,
                                "schema": {"type": "string"}}],
                "responses": {"200": {}},
            }
        },
        "/api/public": {
            "get": {"responses": {"200": {}}}
        },
        "/api/orders": {
            "post": {
                "security": [{"bearer": []}],
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "required": ["item"],
                    "properties": {"item": {"type": "string"}}}}}},
                "responses": {"200": {}},
            }
        },
    },
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _authorized(self):
        auth = self.headers.get("Authorization", "")
        if MODE == "fixed":
            return auth == "Bearer alice"
        return bool(auth)  # vulnerable: any token

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/api/public":
            self._send(200, {"public": True})
        elif p.startswith("/api/orders/"):
            if self._authorized():
                self._send(200, DATA)
            else:
                self._send(401, {"error": "unauthorized"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        p = self.path.split("?")[0]
        if p == "/api/orders":
            if self._authorized():
                self._send(200, DATA)
            else:
                self._send(401, {"error": "unauthorized"})
        else:
            self._send(404, {"error": "not found"})


IDENTITIES = {"identities": {
    "owner": {"headers": {"Authorization": "Bearer alice"}},
    "tester": {"headers": {"Authorization": "Bearer bob"}},
}}


def run_case(name, mode, check):
    global MODE
    MODE = mode
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as d:
        spec_path = f"{d}/spec.json"
        id_path = f"{d}/ids.json"
        cfg_path = f"{d}/cfg.json"
        json.dump(SPEC, open(spec_path, "w"))
        json.dump(IDENTITIES, open(id_path, "w"))
        json.dump({"confirm": True, "spec": spec_path,
                   "allow_state_change": True,
                   "path_params": {"id": "1"}}, open(cfg_path, "w"))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                O.run([f"http://127.0.0.1:{srv.server_address[1]}"],
                      identities=id_path, openapi=cfg_path)
        except Exception as e:  # noqa: BLE001
            print(f"  exception: {e}")
    srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("fixed: protected rejects tester/anon; public skipped", "fixed",
                 lambda c: len(c) == 0),
        run_case("vulnerable: tester + anon get owner JSON -> CRITICAL", "vuln",
                 lambda c: sum(1 for s, _, _ in c if s == "CRITICAL") >= 2),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
