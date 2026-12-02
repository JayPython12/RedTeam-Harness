#!/usr/bin/env python3
import json, os, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, ".")
import provision as P

STATE = {"codes": {}, "verified": set(), "messages": []}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path == "/inbox":
            return self._json(200, {"messages": STATE["messages"]})
        self._json(200, {"ok": True})
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        p = self.path.split("?")[0]
        if p == "/register":
            email = body.get("email", ""); code = "654321"
            STATE["codes"][email] = code
            STATE["messages"].append({"to": [email], "subject": "verify",
                                      "body": f"Your code is {code}"})
            return self._json(200, {"ok": True})
        if p == "/verify":
            email = body.get("email", ""); code = body.get("code", "")
            if STATE["codes"].get(email) != code:
                return self._json(400, {"error": "bad code"})
            STATE["verified"].add(email)
            return self._json(200, {"ok": True})
        if p == "/login":
            email = body.get("email", "")
            if email not in STATE["verified"]:
                return self._json(401, {"error": "unverified"})
            return self._json(200, {"token": "tok-" + email})
        self._json(404, {"error": "not found"})

def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        scope = os.path.join(d, "scope.yaml")
        open(scope, "w").write('engagement: t\nin_scope: ["127.0.0.1"]\nmax_rps: 20\n')
        cfg = {
            "confirm": True, "allow_account_creation": True, "base_url": base,
            "inbox": {"type": "http", "url": base + "/inbox"},
            "signup": {"path": "/register", "method": "POST",
                       "json": {"email": "{email}", "password": "{password}"}},
            "verify": {"type": "code", "code_regex": "\\b\\d{6}\\b",
                       "path": "/verify", "method": "POST",
                       "json": {"email": "{email}", "code": "{code}"}},
            "login": {"path": "/login", "method": "POST",
                      "json": {"email": "{email}", "password": "{password}"},
                      "extract": {"token": "token", "header": "Authorization",
                                  "prefix": "Bearer "}},
            "accounts": [{"role": "owner", "email": "owner+{rand}@lab.test",
                          "password": "Passw0rd!123"}],
        }
        out = P.provision(cfg, scope)
        hdr = out["identities"]["owner"]["headers"]
        ok = hdr.get("Authorization", "").startswith("Bearer tok-owner+")
        print(f"[{'PASS' if ok else 'FAIL'}] signup -> verify -> login: {hdr}")

        cfg2 = dict(cfg); cfg2["allow_account_creation"] = False
        try:
            P.provision(cfg2, scope); ok2 = False
        except Exception:
            ok2 = True
        print(f"[{'PASS' if ok2 else 'FAIL'}] account-creation gate")
    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if ok and ok2 else "FAILURES")
    return 0 if ok and ok2 else 1

if __name__ == "__main__":
    sys.exit(main())
