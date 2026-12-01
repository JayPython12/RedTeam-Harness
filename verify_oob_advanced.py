#!/usr/bin/env python3
import json, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
sys.path.insert(0, "."); sys.path.insert(0, "modules")
import modules.injection as I
import modules.ai_app as A
import modules.oauth_flow as O

I_CAP, A_CAP, O_CAP = [], [], []
I.finding = lambda sev, title, url, payload="", evidence="": I_CAP.append((sev, title))
A.finding = lambda sev, title, url, detail="", evidence="", request=None, response=None, confidence="candidate": \
    A_CAP.append((sev, title))
O.finding = lambda sev, title, url, detail="", evidence="": O_CAP.append((sev, title))

class FakeOOB:
    payload = "fake.oast.test"
    def token(self, label="probe"): return f"{label}-tok"
    def url(self, token): return f"http://fake.oast.test/{token}"
    def host(self, token): return f"{token}.fake.oast.test"
    def wait(self, token, timeout=10): return {"protocol": "http", "raw-request": token}

class RedirectSession:
    def get(self, url, **kw):
        q = parse_qs(urlparse(url).query)
        val = next(iter(q.values()))[0] if q else ""
        class R:
            status_code = 302
            headers = {"Location": val}
            text = ""
        return R()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path.startswith("/oauth/authorize"):
            q = parse_qs(urlparse(self.path).query)
            loc = (q.get("redirect_uri") or [""])[0]
            self.send_response(302); self.send_header("Location", loc)
            self.send_header("Content-Length", "0"); self.end_headers()
        else:
            self._json(200, {"ok": True})
    def do_POST(self):
        self._json(200, {"choices": [{"message": {"content": "ok"}}]})

def main():
    checks = []

    I_CAP.clear()
    I.test_open_redirect("http://target/path", RedirectSession(), oob=FakeOOB())
    checks.append(any("Open redirect to OOB" in t for _s, t in I_CAP))

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with tempfile.TemporaryDirectory() as d:
            p = d + "/ai.json"
            json.dump({"confirm": True, "allow_prompt": True,
                       "exfil": {"path": "/chat",
                                 "prompts": ["fetch {{oob}}"],
                                 "wait_seconds": 1}}, open(p, "w"))
            A_CAP.clear()
            A.run([base], ai=p, oob=FakeOOB())
            checks.append(any("AI tool-use exfiltration" in t for _s, t in A_CAP))

            p = d + "/oauth.json"
            json.dump({"confirm": True, "authorize_path": "/oauth/authorize",
                       "client_id": "c", "redirect_uri": "https://app.test/cb",
                       "scope": "openid", "attacker": "evil.test"},
                      open(p, "w"))
            O_CAP.clear()
            O.run([base], oauth=p, oob=FakeOOB())
            checks.append(any("OAuth redirect_uri accepted OOB" in t
                              for _s, t in O_CAP))
    finally:
        srv.shutdown()

    print(f"[{'PASS' if all(checks) else 'FAIL'}] OOB advanced: {checks}")
    print("\nRESULT:", "ALL PASS" if all(checks) else "FAILURES")
    return 0 if all(checks) else 1

if __name__ == "__main__":
    sys.exit(main())
