#!/usr/bin/env python3
import contextlib, importlib, io, json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.captcha as C
importlib.reload(C)

CAP = []
C.finding = lambda sev, title, url, detail="", evidence="", confidence="confirmed": CAP.append((sev, title, url))
MODE = "fixed"
USED = set()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        body = b'<html><script src="https://www.google.com/recaptcha/api.js"></script></html>'
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        tok = body.get("captcha", "")
        if MODE == "fixed":
            if tok != "valid" or tok in USED:
                return self._json(400, {"error": "captcha failed"})
            USED.add(tok)
            return self._json(200, {"status": "success"})
        return self._json(200, {"status": "success"})

def run_case(name, mode, check):
    global MODE
    MODE = mode; CAP.clear(); USED.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    cfg = {"confirm": True, "allow_state_change": True, "path": "/register",
           "method": "POST", "transport": "json",
           "body": {"email": "x+{rand}@lab.test", "captcha": "valid"},
           "token_field": "captcha", "valid_token": "valid",
           "success": {"status": [200], "regex": "success"}}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh); path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            C.run([base], captcha=path)
    finally:
        srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    return ok

def main():
    results = [
        run_case("fixed: missing/empty/static/replay rejected", "fixed",
                 lambda c: not any(s == "HIGH" for s, *_ in c)),
        run_case("vulnerable: missing token accepted", "vulnerable",
                 lambda c: any(s == "HIGH" and "token omitted" in t
                               for s, t, _ in c)),
        run_case("vulnerable: replay accepted", "vulnerable",
                 lambda c: any("replayed token" in t for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
