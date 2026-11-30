#!/usr/bin/env python3
"""Behavioural tests for coverage.py and its scope-guard hook."""
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import coverage as C  # noqa: E402
import scope as S  # noqa: E402
import requests  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    cov = C.Coverage()
    cov.record("GET", "https://api.test/v1/users?page=2&limit=10", "authz")
    cov.record("POST", "https://api.test/v1/users", "authz")
    cov.mark_findings([{"module": "authz", "method": "GET",
                        "url": "https://api.test/v1/users?page=2",
                        "request": {"method": "GET",
                                    "url": "https://api.test/v1/users?page=2"}}])
    entries = cov.entries
    checks = [
        entries["GET /v1/users"]["count"] == 2,
        entries["GET /v1/users"]["params"] == ["limit", "page"],
        entries["GET /v1/users"]["status"] == "vulnerable",
        entries["POST /v1/users"]["status"] == "tested",
        cov.gaps([{"method": "GET", "path": "/v1/users"},
                  {"method": "DELETE", "path": "/v1/users/1"}]) ==
        [{"method": "DELETE", "path": "/v1/users/1", "params": []}],
    ]
    ok = all(checks)
    print(f"[{'PASS' if ok else 'FAIL'}] ledger record/params/gaps: {checks}")

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "coverage.json")
        cov.path = path
        cov.save()
        back = C.Coverage(path)
        save_ok = (back.summary()["paths"] == 2
                   and back.entries["GET /v1/users"]["status"] == "vulnerable"
                   and "page" in back.entries["GET /v1/users"]["params"])
    print(f"[{'PASS' if save_ok else 'FAIL'}] save/load round-trip")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    guard_cov = C.Coverage()
    S.install_guard(S.Scope(in_scope=["127.0.0.1"]), coverage=guard_cov)
    try:
        requests.get(f"http://127.0.0.1:{srv.server_address[1]}/api/probe?x=1",
                     timeout=3)
    finally:
        S.uninstall_guard()
        srv.shutdown()
    guard_ok = guard_cov.summary()["paths"] == 1 and \
        "GET /api/probe" in guard_cov.entries
    print(f"[{'PASS' if guard_ok else 'FAIL'}] guard records requests")

    ok = ok and save_ok and guard_ok
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
