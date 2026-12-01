#!/usr/bin/env python3
import json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.blind_xss as B

CAP = []
B.finding = lambda sev, title, url, detail="", evidence="", request=None, response=None, confidence="confirmed": \
    CAP.append((sev, title, url))

HITS = {"n": 0}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self):
        body = b'{"ok":true}'
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_GET = do_POST = _send

class FakeOOB:
    def __init__(self, hit=True): self.hit = hit
    def token(self, label="xss"): return "xsstok"
    def url(self, token): return f"http://fake.oast/{token}"
    def wait(self, token, timeout=30): return {"protocol": "http"} if self.hit else None

def run_case(name, hit, confirm, check):
    CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    cfg = {"confirm": confirm, "allow_state_change": True,
           "wait_seconds": 1,
           "endpoints": [{"method": "POST", "path": "/comment",
                          "body": {"text": "{{payload}}"}}]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh); path = fh.name
    try:
        B.run([base], xss=path, oob=FakeOOB(hit))
    finally:
        srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    return ok

def main():
    results = [
        run_case("callback -> CRITICAL", True, True,
                 lambda c: any(s == "CRITICAL" and "Stored/blind XSS" in t
                               for s, t, _ in c)),
        run_case("no callback -> no finding", False, True, lambda c: len(c) == 0),
        run_case("confirm false -> refuse", True, False, lambda c: len(c) == 0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
