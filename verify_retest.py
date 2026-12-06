#!/usr/bin/env python3
"""Behavioural tests for retest.py (replay, dispositions, state-change gate)."""
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import retest as R  # noqa: E402
import scope as S  # noqa: E402

SEEN = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        SEEN.append(("GET", self.path, self.headers.get("X-Replay")))
        if self.path.startswith("/api/jwt"):
            if self.headers.get("Authorization") == "Bearer forged.token.sig":
                self._send(200, '{"role":"admin","email":"admin@lab.test"}')
            else:
                self._send(401, '{"error":"unauthorized"}')
        elif self.path.startswith("/api/user"):
            self._send(200, '{"email":"owner@lab.test","role":"customer"}')
        elif self.path.startswith("/api/gone"):
            self._send(404, '{"error":"not found"}')
        elif self.path.startswith("/api/forbidden"):
            self._send(401, '{"error":"unauthorized"}')
        elif self.path.startswith("/api/changed"):
            self._send(200, '{"ok":true}')
        else:
            self._send(200, '{"ok":true}')

    def do_POST(self):
        SEEN.append(("POST", self.path, self.headers.get("X-Replay")))
        self._send(200, '{"ok":true,"created":1}')


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    with tempfile.TemporaryDirectory() as d:
        scope_path = os.path.join(d, "scope.yaml")
        with open(scope_path, "w") as fh:
            fh.write('engagement: t\nin_scope: ["127.0.0.1"]\n')
        ids_path = os.path.join(d, "ids.json")
        with open(ids_path, "w") as fh:
            json.dump({"identities": {"tester": {
                "headers": {"X-Replay": "tester"}}}}, fh)

        findings = [
            {"id": "F-1", "module": "authz", "severity": "CRITICAL",
             "title": "Cross-account access (BOLA): GET /api/user",
             "url": base + "/api/user", "confidence": "confirmed",
             "request": {"method": "GET", "url": base + "/api/user",
                         "identity": "tester"},
             "response": {"status": 200,
                          "excerpt": '{"email":"owner@lab.test"'}},
            {"id": "F-2", "module": "authz", "severity": "MEDIUM",
             "title": "Stale: GET /api/gone", "url": base + "/api/gone",
             "confidence": "confirmed",
             "request": {"method": "GET", "url": base + "/api/gone",
                         "identity": "tester"},
             "evidence": "not found"},
            {"id": "F-3", "module": "coverage_fuzz", "severity": "CRITICAL",
             "title": "Mass-assignment echo: role", "url": base + "/api/mutate",
             "confidence": "confirmed",
             "request": {"method": "POST", "url": base + "/api/mutate",
                         "identity": "tester"},
             "response": {"excerpt": '{"ok":true'}},
            {"id": "F-4", "module": "creds", "severity": "LOW",
             "title": "candidate", "url": base + "/api/user",
             "confidence": "candidate", "evidence": "maybe"},
            {"id": "F-6", "module": "authz", "severity": "HIGH",
             "title": "Auth denied after change: GET /api/forbidden",
             "url": base + "/api/forbidden", "confidence": "confirmed",
             "request": {"method": "GET", "url": base + "/api/forbidden",
                         "identity": "tester"},
             "evidence": "forbidden"},
            {"id": "F-7", "module": "sqli", "severity": "HIGH",
             "title": "Marker missing: GET /api/changed",
             "url": base + "/api/changed", "confidence": "confirmed",
             "request": {"method": "GET", "url": base + "/api/changed",
                         "identity": "tester"},
             "response": {"excerpt": "old-marker-xyz"}},
        ]

        try:
            payload, confirmed = R.retest(findings, scope_path, ids_path,
                                          allow_state_change=False,
                                          include_candidate=False,
                                          output_dir=d, max_rps=20)
        finally:
            S.uninstall_guard()

        got = {r["id"]: r for r in payload["results"]}
        checks = [
            got["F-1"]["status"] == "confirmed",
            got["F-2"]["status"] == "endpoint_gone",
            got["F-3"]["status"] == "skipped",
            "F-4" not in got,
            got["F-6"]["status"] == "authz_changed",
            got["F-7"]["status"] == "inconclusive",
            len(confirmed) == 1 and confirmed[0]["id"] == "F-1",
            any(m == "GET" and path.startswith("/api/user")
                and header == "tester" for m, path, header in SEEN),
            os.path.exists(os.path.join(d, "retest.json")),
            os.path.exists(os.path.join(d, "findings_confirmed.json")),
        ]
        print(f"[{'PASS' if all(checks) else 'FAIL'}] "
              f"replay/dispositions/gate: {checks}")

        SEEN.clear()
        try:
            payload2, confirmed2 = R.retest(
                [findings[2]], scope_path, ids_path, allow_state_change=True,
                include_candidate=False, output_dir=d, max_rps=20)
        finally:
            S.uninstall_guard()
        checks2 = [
            payload2["results"][0]["status"] == "confirmed",
            len(confirmed2) == 1,
            any(m == "POST" for m, _p, _h in SEEN),
        ]
        print(f"[{'PASS' if all(checks2) else 'FAIL'}] "
              f"state-change replay when allowed: {checks2}")

        jwt_finding = {
            "id": "F-5", "module": "jwt_audit", "severity": "CRITICAL",
            "title": "JWT accepted after alg=none",
            "url": base + "/api/jwt", "confidence": "confirmed",
            "request": {"method": "GET", "url": base + "/api/jwt",
                        "identity": "forged-jwt"},
            "response": {"excerpt": '{"role":"admin"'},
            "artifact": {"type": "jwt", "mutation": "alg=none",
                         "token": "forged.token.sig"},
        }
        SEEN.clear()
        try:
            payload3, confirmed3 = R.retest(
                [jwt_finding], scope_path, ids_path, allow_state_change=False,
                include_candidate=False, output_dir=d, max_rps=20)
        finally:
            S.uninstall_guard()
        checks3 = [
            payload3["results"][0]["status"] == "confirmed",
            payload3["results"][0].get("artifact") == "jwt",
            any(m == "GET" and pth.startswith("/api/jwt") for m, pth, _h in SEEN),
            len(confirmed3) == 1,
        ]
        print(f"[{'PASS' if all(checks3) else 'FAIL'}] JWT artifact replay: {checks3}")

    srv.shutdown()
    ok = all(checks) and all(checks2) and all(checks3)
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
