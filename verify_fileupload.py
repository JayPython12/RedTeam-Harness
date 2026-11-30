#!/usr/bin/env python3
"""Behavioural tests for modules/fileupload.py (gated uploads + execution proof)."""
import contextlib
import importlib
import io
import json
import re
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.fileupload as F  # noqa: E402
importlib.reload(F)

captured = []
F.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "benign"
POSTS = {"n": 0}
LAST = {"body": b""}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, status, body, ctype=b"application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/uploads/shell.php"):
            if MODE == "source":
                self._reply(200, LAST["body"], b"text/plain")
            elif MODE == "exec":
                m = re.search(rb"PWNED_[a-z0-9]+", LAST["body"])
                self._reply(200, m.group(0) if m else b"no marker", b"text/plain")
            else:
                self._reply(404, b"not found", b"text/plain")
        else:
            self._reply(200, b'{"ok":true}')

    def do_POST(self):
        POSTS["n"] += 1
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n) if n else b""
        if MODE in ("benign", "fixed"):
            self._reply(404 if MODE == "benign" else 403, b'{"error":"no"}')
            return
        if b"PWNED_" in body:
            LAST["body"] = body
        self._reply(200, b'{"success":true,"url":"/uploads/shell.php"}')

    do_HEAD = do_GET


def run_case(name, mode, use_config, check):
    global MODE
    MODE = mode
    POSTS["n"] = 0
    LAST["body"] = b""
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    path = None
    if use_config:
        cfg = {"confirm": True, "allow_state_change": True,
               "endpoints": [{"url": "/upload", "field": "file",
                              "retrieval": "/uploads/"}]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(cfg, fh)
            path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            F.run([base], upload=path)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured, POSTS["n"])
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings, "
          f"{POSTS['n']} POSTs")
    return ok


def main():
    results = [
        run_case("no --upload config -> refuse, zero POSTs", "benign", False,
                 lambda c, n: len(c) == 0 and n == 0),
        run_case("benign/fixed upload 404 -> 0", "benign", True,
                 lambda c, n: len(c) == 0),
        run_case("PHP source returned: source disclosure, not RCE", "source", True,
                 lambda c, n: any("source readable" in t.lower() for _s, t, _u in c)
                 and not any("executed" in t.lower() for _s, t, _u in c)),
        run_case("PHP executed: marker without <?php -> CRITICAL", "exec", True,
                 lambda c, n: any(s == "CRITICAL" and "executed" in t.lower()
                                  for s, t, _u in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
