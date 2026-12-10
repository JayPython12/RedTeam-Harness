#!/usr/bin/env python3
"""Regression: SSTI/CRLF must not fire on ordinary SPA/data responses."""
import sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.injection as I

CAP = []
I.finding = lambda sev, title, url, payload="", evidence="": CAP.append((sev, title))

MODE = "spa"

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        if MODE == "spa":
            body = b"<html><body>49 <script>app()</script></body></html>"
        else:
            body = (b"<html><body>Result: 51317</body></html>" if "7331*7" in q
                    else b"<html><body>Result: 0</body></html>")
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_POST(self): self.do_GET()

def run(mode):
    global MODE
    MODE = mode; CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/?q=test"
    s = __import__("requests").Session()
    try:
        I.test_ssti(url, s, [{"type": "get", "name": "q", "original": "test"}])
        I.test_crlf(url, s)
    finally:
        srv.shutdown()
    return list(CAP)

def main():
    spa = run("spa")
    real = run("ssti")
    ok1 = not any("SSTI" in t for _s, t in spa)
    ok2 = not any("Response Splitting" in t for _s, t in spa)
    ok3 = any("SSTI" in t for _s, t in real)
    checks = [ok1, ok2, ok3]
    print(f"[{'PASS' if all(checks) else 'FAIL'}] SSTI/CRLF false positives: {checks}")
    print("\nRESULT:", "ALL PASS" if all(checks) else "FAILURES")
    return 0 if all(checks) else 1

if __name__ == "__main__":
    sys.exit(main())
