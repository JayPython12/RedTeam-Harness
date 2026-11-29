#!/usr/bin/env python3
"""Behavioural tests for modules/coverage_fuzz.py."""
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
import modules.coverage_fuzz as C  # noqa: E402
importlib.reload(C)

captured = []
C.finding = lambda sev, title, url, detail="", evidence="": \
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
        qty = body.get("qty")
        item = body.get("item", "")

        if MODE == "fixed":
            if not isinstance(qty, int) or qty <= 0 or not isinstance(item, str):
                self._send(400, {"error": "invalid"})
                return
            self._send(201, {"id": 1, "qty": qty, "item": item})
            return

        if not isinstance(qty, int):
            self._send(500, {"error": "Traceback: TypeError at handler.py:10"})
        elif "is_admin" in body:
            self._send(200, {"id": 1, "qty": qty, "is_admin": True})
        elif qty <= 0:
            self._send(200, {"id": 1, "qty": qty})
        elif "crash" in str(item):
            self._send(500, {"error": "Traceback: boom"})
        else:
            self._send(201, {"id": 1, "qty": qty, "item": item})


CFG = {"confirm": True, "allow_state_change": True, "endpoint": "/api/orders",
       "method": "POST", "seed": {"item": "x", "qty": 1},
       "iterations": 80, "time_budget": 15, "random_seed": 0}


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
            C.run([f"http://127.0.0.1:{srv.server_address[1]}"], coverage=path)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("fixed: validates, no anomalies -> 0", "fixed",
                 lambda c: len(c) == 0),
        run_case("vuln: finds mass assignment + 5xx + negative", "vulnerable",
                 lambda c: any(s == "CRITICAL" and "Mass-assignment" in t
                               for s, t, _ in c)
                 and any(s == "HIGH" and "Unhandled" in t for s, t, _ in c)
                 and any(s == "HIGH" and "Negative/zero" in t for s, t, _ in c)),
    ]

    # Regression: nested privileged echo + unique create-field freshening.
    import modules.coverage_fuzz as C
    nested_ok = (C._contains_priv({"status": "ok", "data": {"role": "admin"}},
                                  "role", "admin")
                 and not C._contains_priv({"data": {"role": "customer"}},
                                          "role", "admin"))
    fresh = C._freshen({"email": "a@b.test", "name": "n"}, 7)
    fresh_ok = fresh["email"].startswith("a+7@") and fresh["email"] != "a@b.test"
    print(f"[{'PASS' if nested_ok else 'FAIL'}] nested privileged echo detection")
    print(f"[{'PASS' if fresh_ok else 'FAIL'}] create-field freshening: {fresh['email']}")
    results.extend([nested_ok, fresh_ok])

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
