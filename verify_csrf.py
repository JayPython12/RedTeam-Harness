#!/usr/bin/env python3
import contextlib, importlib, io, json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.csrf as C
importlib.reload(C)

CAP = []
C.finding = lambda sev, title, url, detail="", evidence="", confidence="candidate": CAP.append((sev, title, url))
MODE = "fixed"

HTML = b"""<html><body>
<form method="post" action="/submit"><input name="message"></form>
<form method="post" action="/safe"><input name="message"><input name="csrf_token" value="x"></form>
</body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = HTML if self.path == "/" else b'{"ok":true}'
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        if self.path == "/api/settings":
            if MODE == "fixed":
                body = b'{"error":"forbidden"}'; self.send_response(403)
            else:
                body = b'{"ok":true}'; self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        else:
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")

def run_case(name, mode, active, check):
    global MODE
    MODE = mode; CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    path = None
    if active:
        cfg = {"confirm": True, "allow_state_change": True,
               "endpoints": [{"method": "POST", "path": "/api/settings",
                              "body": {"theme": "x"}}]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(cfg, fh); path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            C.run([base], csrf=path)
    finally:
        srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    return ok

def main():
    results = [
        run_case("form without token only", "fixed", False,
                 lambda c: any("without CSRF token" in t and "/submit" in u
                               for _s, t, u in c)
                 and not any("/safe" in u for _s, t, u in c)),
        run_case("active fixed -> 403, no finding", "fixed", True,
                 lambda c: not any("cross-origin" in t for _s, t, _u in c)),
        run_case("active vulnerable -> 200, HIGH", "vulnerable", True,
                 lambda c: any(s == "HIGH" and "cross-origin" in t
                               for s, t, _u in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
