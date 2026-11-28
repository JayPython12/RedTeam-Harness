#!/usr/bin/env python3
"""Behavioural tests for modules/defi_advanced.py (JS bundle detectors)."""
import contextlib
import importlib
import io
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.defi_advanced as DA  # noqa: E402
importlib.reload(DA)

captured = []
DA.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

PAGE = b'<html><script src="/app.js"></script></html>'
JS_DIRTY = (b'const net="ropsten";'
            b'const addr="0x1111111111111111111111111111111111111111";')
JS_CLEAN = b'const addr="0x1111111111111111111111111111111111111111";'
MODE = "clean"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _r(self):
        if self.path == "/":
            body, status, ctype = PAGE, 200, "text/html"
        elif self.path == "/app.js":
            body = JS_DIRTY if MODE == "dirty" else JS_CLEAN
            status, ctype = 200, "application/javascript"
        else:
            body, status, ctype = b"", 404, "text/plain"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = _r


def run_case(name, mode, check):
    global MODE
    MODE = mode
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        session = requests.Session()
        with contextlib.redirect_stdout(io.StringIO()):
            DA.scan_js_for_contracts(url, session)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("benign: JS without deprecated testnet refs", "clean",
                 lambda c: len(c) == 0),
        run_case("deprecated testnet (ropsten) in JS -> MEDIUM", "dirty",
                 lambda c: any(s == "MEDIUM" and "Deprecated testnet" in t
                               for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
