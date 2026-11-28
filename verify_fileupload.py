#!/usr/bin/env python3
"""Behavioural tests for modules/fileupload.py (MIME bypass acceptance)."""
import contextlib
import importlib
import io
import sys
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
UPLOAD_OK = b'{"success":true,"url":"/uploads/shell.php"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self):
        if MODE == "benign":
            body, status = b"", 404
        elif self.command == "POST":
            body, status = UPLOAD_OK, 200
        else:
            body, status = b'{"ok":true}', 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_OPTIONS = _reply


def run_case(name, mode, check):
    global MODE
    MODE = mode
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            F.run([f"http://127.0.0.1:{srv.server_address[1]}"],
                  auth_token=None, oob_domain=None)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("benign: upload endpoints 404", "benign",
                 lambda c: len(c) == 0),
        run_case("upload accepts php with image/jpeg + returns path", "vulnerable",
                 lambda c: any("upload" in t.lower() for _, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
