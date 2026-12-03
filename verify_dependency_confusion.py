#!/usr/bin/env python3
"""Behavioural test for dependency-confusion package checks."""
import contextlib
import importlib
import io
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.dependency_confusion as D
importlib.reload(D)

MANIFEST = {"dependencies": {"@corp/internal": "1.0.0", "lodash": "4.17.21"}}
REQUESTS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        REQUESTS.append(self.path)
        path = urlparse(self.path).path
        if path == "/package.json":
            return self._send(200, json.dumps(MANIFEST))
        if path.startswith("/npm/"):
            name = unquote(path[len("/npm/"):])
            if name == "@corp/internal":
                return self._send(404, '{"error":"not found"}')
            if name == "lodash":
                return self._send(200, '{"name":"lodash"}')
        return self._send(404, "{}")


def run_case(name, check, manifest, expect, confirm=True):
    D.FINDINGS.clear()
    D._SEEN.clear()
    REQUESTS.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/dep.json"
        scope = f"{d}/scope.yaml"
        json.dump({"confirm": confirm, "check_registries": check,
                   "manifests": [{"path": manifest}],
                   "npm_registry": base + "/npm"}, open(cfg, "w"))
        open(scope, "w").write('engagement: dep-test\nin_scope: ["127.0.0.1"]\n')
        from scope import Scope, install_guard
        install_guard(Scope.load(scope))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = D.run([base], dep_confusion=cfg)
        finally:
            srv.shutdown()
    ok = expect(findings)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(findings)} findings")
    return ok


def main():
    results = [
        run_case("unregistered @corp package -> HIGH", True, "/package.json",
                 lambda f: any(x["severity"] == "HIGH" and "@corp/internal" in x["title"]
                               for x in f)),
        run_case("registry check disabled -> MEDIUM", False, "/package.json",
                 lambda f: any(x["severity"] == "MEDIUM" and "@corp/internal" in x["title"]
                               for x in f)),
        run_case("no manifest -> no finding", True, "/missing.json",
                 lambda f: len(f) == 0),
        run_case("gate off -> no requests", True, "/package.json",
                 lambda f: len(f) == 0 and not REQUESTS, confirm=False),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
