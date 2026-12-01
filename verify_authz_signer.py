#!/usr/bin/env python3
"""Authz + request-signing integration (HMAC)."""
import contextlib, hashlib, hmac, importlib, io, json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.authz as A
importlib.reload(A)

SECRET = "signer-integration-secret"
MODE = "fixed"
CAP = []
SIGNED = {"valid": 0, "missing": 0, "bad": 0}
A.finding = lambda sev, title, url, detail="", evidence="": CAP.append((sev, title, url))

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        path = self.path.split("?")[0]
        if path != "/api/signed":
            return self._send(404, {"error": "not found"})
        auth = self.headers.get("Authorization", "")
        sig = self.headers.get("X-Signature", "")
        if not sig:
            SIGNED["missing"] += 1
            return self._send(401, {"error": "unsigned"})
        want = hmac.new(SECRET.encode(), f"GET\n{path}".encode(),
                        hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, want):
            SIGNED["bad"] += 1
            return self._send(401, {"error": "bad signature"})
        SIGNED["valid"] += 1
        if auth == "Bearer owner":
            return self._send(200, {"id": 1, "email": "owner@eval.test"})
        if auth == "Bearer tester":
            if MODE == "vulnerable":
                return self._send(200, {"id": 1, "email": "owner@eval.test"})
            return self._send(403, {"error": "denied"})
        return self._send(401, {"error": "auth"})

def run_case(name, mode, check):
    global MODE
    MODE = mode; CAP.clear(); SIGNED.update(valid=0, missing=0, bad=0)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    signer = {"type": "hmac", "secret": SECRET,
              "string": "{method}\n{path}", "header": "X-Signature"}
    with tempfile.TemporaryDirectory() as d:
        ip = d + "/ids.json"
        json.dump({"identities": {
            "owner": {"headers": {"Authorization": "Bearer owner"}, "signer": signer},
            "tester": {"headers": {"Authorization": "Bearer tester"}, "signer": signer},
        }}, open(ip, "w"))
        ap = d + "/authz.json"
        json.dump({"allow_state_change": False, "requests": [
            {"method": "GET", "path": "/api/signed", "expect": "owner_only"}]},
            open(ap, "w"))
        with contextlib.redirect_stdout(io.StringIO()):
            A.run([base], identities=ip, authz=ap)
    srv.shutdown()
    ok = check(CAP, SIGNED)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: findings={len(CAP)} "
          f"signed={SIGNED}")
    return ok

def main():
    results = [
        run_case("fixed: signed owner/tester, 403 -> no finding", "fixed",
                 lambda c, s: len(c) == 0 and s["valid"] >= 2 and s["bad"] == 0),
        run_case("vuln: signed tester gets owner data -> BOLA", "vulnerable",
                 lambda c, s: any("BOLA" in t for _sev, t, _u in c)
                 and s["valid"] >= 2 and s["bad"] == 0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
