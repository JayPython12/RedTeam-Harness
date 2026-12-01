#!/usr/bin/env python3
import contextlib, importlib, io, json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.shadow_api as S
importlib.reload(S)

MODE = "vuln"
CAP = []
S.finding = lambda sev, title, url, detail="", evidence="", request=None, response=None, confidence="candidate": \
    CAP.append((sev, title, url, confidence))

SPEC = {"openapi": "3.0.0", "paths": {
    "/v2/orders": {"get": {}},
    "/v2/orders/{id}": {"get": {}, "delete": {}},
}}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        p = self.path.split("?")[0]; auth = self.headers.get("Authorization", "")
        if p == "/openapi.json": return self._send(200, SPEC)
        if p == "/v2/admin": return self._send(200, {"users": ["a"]})
        if p == "/v1/orders":
            if MODE == "fixed" and auth != "Bearer owner": return self._send(401, {"error": "auth"})
            return self._send(200, {"orders": [{"id": 1}]})
        if p == "/v2/orders":
            if auth != "Bearer owner": return self._send(401, {"error": "auth"})
            return self._send(200, {"orders": [{"id": 1}]})
        return self._send(404, {"error": "not found"})

def run_case(name, mode, check):
    global MODE
    MODE = mode; CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        routes = {"routes": [{"method": "GET", "path": "/v2/orders"},
                             {"method": "GET", "path": "/v2/admin"}]}
        rp = d + "/routes.json"; json.dump(routes, open(rp, "w"))
        cfg = {"confirm": True, "specs": ["/openapi.json"], "routes": rp,
               "versions": ["v1", "v2", "v3"]}
        cp = d + "/shadow.json"; json.dump(cfg, open(cp, "w"))
        ip = d + "/ids.json"
        json.dump({"identities": {"owner": {"headers": {"Authorization": "Bearer owner"}}}}, open(ip, "w"))
        with contextlib.redirect_stdout(io.StringIO()):
            S.run([base], shadow=cp, identities=ip)
    srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    if not ok:
        for c in CAP: print("   ", c)
    return ok

def main():
    results = [
        run_case("vuln: legacy v1 anonymous + undocumented admin", "vuln",
                 lambda c: any(s == "HIGH" and "auth regression" in t for s, t, *_ in c)
                 and any("Undocumented API route" in t for s, t, *_ in c)),
        run_case("fixed: legacy v1 requires auth -> no HIGH", "fixed",
                 lambda c: not any(s == "HIGH" for s, *_ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
