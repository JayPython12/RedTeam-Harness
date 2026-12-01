#!/usr/bin/env python3
"""SPA catch-all must not be reported as an admin panel."""
import contextlib, importlib, io, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.credential_exposure as C
importlib.reload(C)

CAP = []
C.finding = lambda sev, title, url, detail="", evidence="": CAP.append((sev, title))

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = b"<!doctype html><html><body><div id=app>app</div></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

def main():
    CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            C.run([f"http://127.0.0.1:{srv.server_address[1]}"],
                  quick=True, budget_seconds=10)
    finally:
        srv.shutdown()
    bad = [t for _s, t in CAP if "Admin panel found" in t]
    ok = not bad
    print(f"[{'PASS' if ok else 'FAIL'}] SPA catch-all not an admin panel: {bad[:2]}")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
