#!/usr/bin/env python3
"""Behavioural test for modules/cloud_identity.py (read-only Entra inventory)."""
import contextlib
import importlib
import io
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.cloud_identity as C
importlib.reload(C)

CAP = []
C.finding = (lambda sev, title, url, detail="", evidence="",
             confidence="candidate": CAP.append((sev, title, url)))
MODE = "vuln"
REQUESTS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        REQUESTS.append(self.path)
        if self.headers.get("Authorization") != "Bearer test-token":
            return self._json(401, {"error": "unauthorized"})
        path = self.path.strip("/")
        if path == "organization":
            return self._json(200, {"value": [{"id": "tenant-1",
                                               "displayName": "Lab"}]})
        if path == "users":
            if MODE == "fixed":
                return self._json(403, {"error": "forbidden"})
            return self._json(200, {"value": [{"id": 1}, {"id": 2}]})
        if path == "applications":
            if MODE == "fixed":
                return self._json(403, {"error": "forbidden"})
            return self._json(200, {"value": [{"appId": "a"}]})
        if path == "servicePrincipals":
            return self._json(200, {"value": []})
        if path == "roleManagement/directory/roleAssignments":
            if MODE == "fixed":
                return self._json(403, {"error": "forbidden"})
            return self._json(200, {"value": [{"id": "r1"}]})
        if path == "policies/authorizationPolicy":
            policy = ("everyone" if MODE == "vuln" else "adminsOnly")
            return self._json(200, {"value": [{"allowInvitesFrom": policy}]})
        return self._json(404, {"error": "not found"})


def run_case(name, mode, confirm, check):
    global MODE
    MODE = mode
    CAP.clear()
    REQUESTS.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/"
    cfg = {"confirm": confirm, "allow_read_only": True, "base": base,
           "allow_hosts": ["127.0.0.1"], "token": "test-token",
           "checks": ["organization", "users", "applications",
                      "servicePrincipals",
                      "roleManagement/directory/roleAssignments",
                      "policies/authorizationPolicy"]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            C.run([base], cloud_id=path)
    finally:
        srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    return ok


def main():
    results = [
        run_case("vulnerable: users enumerable + guest policy open", "vuln", True,
                 lambda c: any(s == "MEDIUM" and "enumeration" in t.lower()
                               for s, t, _ in c)
                 and any("Guest invitation" in t for _s, t, _ in c)),
        run_case("fixed: directory reads forbidden, guest restricted", "fixed", True,
                 lambda c: not any(s in ("HIGH", "MEDIUM") for s, _t, _u in c)),
        run_case("gate off: refused with zero requests", "vuln", False,
                 lambda c: len(c) == 0 and not REQUESTS),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
