#!/usr/bin/env python3
"""End-to-end test for --target-manifest target/auth/identity integration."""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    seen = []

    def _send(self):
        Handler.seen.append(self.headers.get("Authorization"))
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_OPTIONS = do_POST = _send

    def log_message(self, *args):
        pass


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        scope = d / "scope.yaml"
        scope.write_text(
            "engagement: manifest-test\n"
            f"in_scope:\n  - '127.0.0.1'\n"
            "max_rps: 20\n")
        manifest = d / "targets.yaml"
        manifest.write_text(
            "version: 1\n"
            "engagement: manifest-test\n"
            "scope: scope.yaml\n"
            "targets:\n"
            "  - name: local\n"
            f"    url: {base}\n"
            "    auth:\n"
            "      type: bearer\n"
            "      token_env: API_TOKEN\n"
            "    roles:\n"
            "      owner:\n"
            "        auth:\n"
            "          type: cookie\n"
            "          cookie_env: OWNER_COOKIE\n"
            "      tester:\n"
            "        auth:\n"
            "          type: bearer\n"
            "          token_env: API_TOKEN\n")
        out = d / "out"
        env = dict(os.environ)
        env["API_TOKEN"] = "manifest-token"
        env["OWNER_COOKIE"] = "owner=manifest"
        p = subprocess.run(
            [sys.executable, "harness.py", "--target-manifest", str(manifest),
             "--modules", "cors", "-o", str(out), "--module-timeout", "30"],
            capture_output=True, text=True, timeout=120, env=env)
        check("harness manifest run", p.returncode == 0)
        if p.returncode != 0:
            print((p.stdout or p.stderr)[-1200:])
        check("manifest bearer applied to requests",
              any(value == "Bearer manifest-token" for value in Handler.seen))
        identities = out / "identities.json"
        check("manifest identities generated", identities.is_file())
        if identities.is_file():
            data = json.loads(identities.read_text())["identities"]
            check("role identities populated",
                  data["owner"]["headers"].get("Cookie") == "owner=manifest" and
                  data["tester"]["headers"].get("Authorization") ==
                  "Bearer manifest-token")
        reports = sorted((out / "reports").glob("report_*.md")) if out.exists() else []
        check("manifest run produced report", bool(reports))

    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
