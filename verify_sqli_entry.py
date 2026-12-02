#!/usr/bin/env python3
import sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.injection as I

CAP = []
I.finding = lambda sev, title, url, payload="", evidence="": CAP.append((sev, title, url))

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, body):
        raw = body.encode(); self.send_response(500 if "SQLITE_ERROR" in body else 200)
        self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if "'" in (self.headers.get("X-Forwarded-For") or "") or "'" in self.path:
            return self._send("<title>SQLITE_ERROR: near quote</title>")
        return self._send("<html>ok</html>")

def main():
    CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    s = __import__("requests").Session()
    try:
        I.test_sqli_entrypoints(base + "/items/1", s)
    finally:
        srv.shutdown()
    titles = [t for _s, t, _u in CAP]
    ok = any("header" in t for t in titles) and any("path segment" in t for t in titles)
    print(f"[{'PASS' if ok else 'FAIL'}] SQLi header/path entry points: {titles}")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
