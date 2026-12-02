#!/usr/bin/env python3
import contextlib, importlib, io, json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.waf_evolve as W
importlib.reload(W)

CAP = []
W.finding = lambda sev, title, url, detail="", evidence="", confidence="confirmed": CAP.append((sev, title, url))
MODE = "vuln"

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, status, body, headers=None):
        raw = body.encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self): self._send(200, '{"ok":true}')
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode()
        if "' OR 1=1" in raw:
            return self._send(403, "Request blocked by security policy",
                              {"Server": "cloudflare"})
        if "%27" in raw:
            if MODE == "vuln":
                return self._send(500, '{"error":"SQLITE_ERROR: near quote"}')
            return self._send(200, '{"ok":true}')
        return self._send(200, '{"ok":true}')

def run_case(name, mode, allow, check):
    global MODE
    MODE = mode; CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    cfg = {"confirm": True, "allow_waf_evasion": allow,
           "endpoint": "/search", "method": "POST", "transport": "json",
           "param": "q", "payload": "' OR 1=1--", "baseline": "test",
           "kind": "sql", "oracle": {"status": [500], "regex": "SQLITE_ERROR"},
           "max_requests": 20}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh); path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            W.run([base], waf=path)
    finally:
        srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    return ok

def main():
    results = [
        run_case("WAF blocks raw, encoded reaches oracle", "vuln", True,
                 lambda c: any(s == "HIGH" and "WAF bypass" in t
                               for s, t, _ in c)),
        run_case("fixed: encoded does not reach oracle", "fixed", True,
                 lambda c: len(c) == 0),
        run_case("missing allow_waf_evasion -> refuse", "vuln", False,
                 lambda c: len(c) == 0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
