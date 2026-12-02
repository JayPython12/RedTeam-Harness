#!/usr/bin/env python3
import contextlib, importlib, io, json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.sqli_extract as S
importlib.reload(S)

CAP = []
S.finding = lambda sev, title, url, detail="", evidence="", confidence="confirmed": CAP.append((sev, title, url))
MODE = "vuln"

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, status, body):
        raw = body.encode(); self.send_response(status)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw)))
        self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        if q == "test":
            return self._send(200, '{"result":"ok"}')
        if "UNION SELECT" in q:
            if MODE == "fixed":
                return self._send(500, '{"error":"SQLITE_ERROR"}')
            if "sqlite_version()" in q:
                return self._send(200, '{"result":"3.45.1"}')
            return self._send(200, '{"result":"union"}')
        return self._send(500, '{"error":"SQLITE_ERROR"}')

def run_case(name, mode, check):
    global MODE
    MODE = mode; CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    cfg = {"confirm": True, "endpoint": "/search", "param": "q",
           "method": "GET", "quote": "'", "comment": "-- -", "max_columns": 3}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh); path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            S.run([base], sqli=path)
    finally:
        srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    return ok

def main():
    results = [
        run_case("vulnerable: extract sqlite_version", "vuln",
                 lambda c: any(s == "CRITICAL" and "sqlite_version" in t for s, t, _ in c)),
        run_case("fixed: UNION rejected -> no extraction", "fixed",
                 lambda c: len(c) == 0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
