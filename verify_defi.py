#!/usr/bin/env python3
"""Behavioural tests for modules/defi.py (hardcoded JS secrets)."""
import contextlib
import importlib
import io
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.defi as D  # noqa: E402
importlib.reload(D)

captured = []
D.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
PAGE_SECRET = (f'<html><body><script>const PK="{PK}";</script></body></html>').encode()
PAGE_CLEAN = b"<html><body><h1>No secrets here</h1></body></html>"
MODE = "clean"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _r(self):
        if self.command == "GET" and self.path in ("/", ""):
            body, status = (PAGE_SECRET if MODE == "secret" else PAGE_CLEAN), 200
        else:
            body, status = b"", 404
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _r


def run_case(name, mode, check):
    global MODE
    MODE = mode
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            D.run([f"http://127.0.0.1:{srv.server_address[1]}"], auth_token=None)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("benign: page without secrets", "clean",
                 lambda c: len(c) == 0),
        run_case("inline Ethereum private key -> CRITICAL", "secret",
                 lambda c: any(s == "CRITICAL" and "Ethereum Private Key" in t
                               for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
