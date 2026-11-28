#!/usr/bin/env python3
"""Behavioural tests for modules/cloud_container.py (IMDS SSRF)."""
import contextlib
import importlib
import io
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.cloud_container as C  # noqa: E402
importlib.reload(C)

captured = []
C.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

IMDS_BODY = (b"ami-id\nami-launch-index\ninstance-id\ni-0abc123\n"
             b"region\nus-east-1\n")
MODE = "metadata"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _r(self):
        if MODE == "metadata":
            body = IMDS_BODY
            self.send_response(200)
        else:
            body = b""
            self.send_response(404)
        self.send_header("Content-Type", "text/plain")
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
            C.run([f"http://127.0.0.1:{srv.server_address[1]}"],
                  auth_token=None, ssrf_param="url")
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("benign: metadata paths 404", "none",
                 lambda c: len(c) == 0),
        run_case("IMDS metadata returned through SSRF param", "metadata",
                 lambda c: any(s == "CRITICAL" and "IMDS" in t
                               for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
