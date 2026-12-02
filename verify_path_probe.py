#!/usr/bin/env python3
import json, os, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.path_probe as P

CAP = []
P.finding = lambda sev, title, url, detail="", evidence="", confidence="candidate": CAP.append((sev, title, url))

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, status, body, ctype):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/api/users": return self._send(200, '{"data":[]}', "application/json")
        if p == "/api/admin": return self._send(401, '{"error":"auth"}', "application/json")
        if p == "/spa": return self._send(200, "<html>app</html>", "text/html")
        return self._send(404, '{"error":"not found"}', "application/json")

def run_case(name, mode, check):
    global MODE
    CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as d:
        wl = os.path.join(d, "paths.txt")
        open(wl, "w").write("/api/users\n/api/admin\n/api/missing\n")
        P.run([f"http://127.0.0.1:{srv.server_address[1]}"], wordlist=wl)
    srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    return ok

def main():
    results = [
        run_case("reachable + protected", "real",
                 lambda c: any(s == "MEDIUM" and "users" in t for s, t, _ in c)
                 and any(s == "LOW" and "admin" in t for s, t, _ in c)
                 and not any("missing" in t for _s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
