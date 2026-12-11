#!/usr/bin/env python3
import json, os, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, ".")
import provision as P

STATE = {"codes": {}, "verified": set(), "messages": [],
         "mode": "normal", "reg_attempts": 0}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, status, obj, headers=None):
        raw = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, str(v))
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
            STATE["reg_attempts"] += 1
            if STATE["mode"] == "429" and STATE["reg_attempts"] == 1:
                return self._json(429, {"error": "slow down"},
                                  headers={"Retry-After": "0"})
            if STATE["mode"] == "captcha":
                raw = b'<html><div class="g-recaptcha"></div></html>'
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers(); self.wfile.write(raw)
                return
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

        STATE["mode"] = "429"; STATE["reg_attempts"] = 0
        try:
            P.provision(cfg, scope); ok3 = STATE["reg_attempts"] == 2
        except Exception:
            ok3 = False
        STATE["mode"] = "normal"
        print(f"[{'PASS' if ok3 else 'FAIL'}] 429 backoff then success")

        STATE["mode"] = "captcha"; STATE["reg_attempts"] = 0
        try:
            P.provision(cfg, scope); ok4 = False
        except Exception as exc:
            ok4 = "CAPTCHA" in str(exc)
        STATE["mode"] = "normal"
        print(f"[{'PASS' if ok4 else 'FAIL'}] CAPTCHA aborts cleanly")
    srv.shutdown()
    passed = all([ok, ok2, ok3, ok4])
    print("\nRESULT:", "ALL PASS" if passed else "FAILURES")
    return 0 if passed else 1

if __name__ == "__main__":
    sys.exit(main())
