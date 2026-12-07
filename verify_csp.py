#!/usr/bin/env python3
"""Behavioural test for CSP parsing and weakness reporting."""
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
import modules.csp_audit as C
importlib.reload(C)

POLICIES = {
    "/none": None,
    "/inline": "default-src 'self'; script-src 'unsafe-inline'",
    "/strict": "default-src 'self'; script-src 'nonce-abc123'",
    "/wild": "script-src *; object-src 'none'",
    "/default-none": "default-src 'none'; script-src 'nonce-abc123'",
    "/json": None,
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/json":
            body = b'{"error":"unauthorized"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        policy = POLICIES.get(path)
        if policy:
            self.send_header("Content-Security-Policy", policy)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    C.FINDINGS.clear()
    C._SEEN.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/csp.json"
        scope = f"{d}/scope.yaml"
        json.dump({"paths": list(POLICIES)}, open(cfg, "w"))
        open(scope, "w").write('engagement: csp-test\nin_scope: ["127.0.0.1"]\n')
        from scope import Scope, install_guard
        install_guard(Scope.load(scope))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = C.run([base], csp=cfg)
        finally:
            srv.shutdown()

    def has(url_path, title_part, severity=None):
        return any(url_path in f["url"] and title_part in f["title"]
                   and (severity is None or f["severity"] == severity)
                   for f in findings)

    checks = [
        ("missing CSP", has("/none", "No Content-Security-Policy", "LOW")),
        ("unsafe-inline", has("/inline", "unsafe-inline", "MEDIUM")),
        ("wildcard", has("/wild", "wildcard", "MEDIUM")),
        ("nonce info", has("/strict", "nonce", "INFO")),
        ("object-src fallback is INFO", has("/strict", "object-src", "INFO")),
        ("object-src covered by default-src 'none'", not has(
            "/default-none", "object-src")),
        ("non-document JSON 401 is skipped", not any(
            f["url"].endswith("/json") for f in findings)),
    ]
    ok = all(v for _n, v in checks)
    for name, value in checks:
        print(f"  [{'PASS' if value else 'FAIL'}] {name}")
    print(f"[{'PASS' if ok else 'FAIL'}] CSP audit: {len(findings)} findings")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
