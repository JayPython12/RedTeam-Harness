#!/usr/bin/env python3
"""Behavioural tests for modules/discovery.py (mutation anomalies)."""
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
import modules.discovery as D  # noqa: E402
importlib.reload(D)

captured = []
D.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "fixed"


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
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, {"ok": True})

    do_HEAD = do_GET

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            body = {}

        if MODE == "fixed":
            if not isinstance(body.get("qty"), int) or body["qty"] <= 0:
                self._send(400, {"error": "invalid qty"})
                return
            self._send(201, {"id": 1, "qty": body["qty"]})
            return

        # vulnerable
        if not isinstance(body.get("qty"), (int, float)):
            self._send(500, {"error": "Traceback: TypeError at handler.py:42"})
        elif "is_admin" in body:
            self._send(200, {"id": 1, "qty": body.get("qty", 1),
                             "is_admin": True})
        elif body.get("qty", 1) <= 0:
            self._send(200, {"id": 1, "qty": body["qty"]})
        else:
            self._send(201, {"id": 1, "qty": body["qty"]})


CFG = {"confirm": True, "allow_state_change": True, "max_mutations": 40,
       "requests": [{"method": "POST", "path": "/api/orders",
                     "body": {"item": "x", "qty": 1}}]}


def run_case(name, mode, check):
    global MODE
    MODE = mode
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(CFG, fh)
        path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            D.run([f"http://127.0.0.1:{srv.server_address[1]}"], discovery=path)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("fixed: validates types, ignores extra fields -> 0", "fixed",
                 lambda c: len(c) == 0),
        run_case("vuln: mass-assignment echo -> CRITICAL", "vulnerable",
                 lambda c: any(s == "CRITICAL" and "Mass-assignment" in t
                               for s, t, _ in c)),
        run_case("vuln: negative accepted + 5xx detail -> HIGH", "vulnerable",
                 lambda c: any(s == "HIGH" and "Negative/zero" in t
                               for s, t, _ in c)
                 and any(s == "HIGH" and "Unhandled" in t for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
