#!/usr/bin/env python3
"""Behavioural tests for the generic target/auth manifest."""
import json
import os
import stat
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import requests

sys.path.insert(0, ".")
import targets as T

SEEN = []
OTHER_URL = ""


class Recorder(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        SEEN.append({
            "port": self.server.server_address[1],
            "path": self.path,
            "x-api-key": self.headers.get("X-API-Key"),
            "authorization": self.headers.get("Authorization"),
        })
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", OTHER_URL)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def origin_checks(check):
    global OTHER_URL
    srv_a = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    srv_b = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    for srv in (srv_a, srv_b):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    port_a = srv_a.server_address[1]
    port_b = srv_b.server_address[1]
    OTHER_URL = f"http://127.0.0.1:{port_b}/other"

    try:
        check("same origin",
              T.same_origin("https://a.test/x", "https://a.test:443/y"))
        check("different port is a different origin",
              not T.same_origin("https://a.test", "https://a.test:8443"))
        check("different scheme is a different origin",
              not T.same_origin("http://a.test", "https://a.test"))

        target = T.Target(
            "local", f"http://127.0.0.1:{port_a}",
            headers={"X-API-Key": "secret"},
            auth={"type": "bearer", "token": "tok"})
        session = requests.Session()
        check("origin guard installs once", target.install(session) and
              not target.install(session))

        SEEN.clear()
        session.get(f"http://127.0.0.1:{port_a}/same")
        check("headers applied same-origin",
              SEEN[0]["x-api-key"] == "secret" and
              SEEN[0]["authorization"] == "Bearer tok")

        SEEN.clear()
        session.get(f"http://127.0.0.1:{port_b}/other")
        check("headers not applied cross-origin",
              SEEN[0]["x-api-key"] is None and
              SEEN[0]["authorization"] is None)

        SEEN.clear()
        session.get(f"http://127.0.0.1:{port_a}/override",
                    headers={"X-API-Key": "explicit"})
        check("explicit header overrides configured",
              SEEN[0]["x-api-key"] == "explicit")

        SEEN.clear()
        session.get(f"http://127.0.0.1:{port_a}/redirect",
                    allow_redirects=True)
        first = next(item for item in SEEN if item["port"] == port_a)
        second = next(item for item in SEEN if item["port"] == port_b)
        check("headers present on first hop",
              first["x-api-key"] == "secret" and
              first["authorization"] == "Bearer tok")
        check("headers stripped on cross-origin redirect",
              second["x-api-key"] is None and
              second["authorization"] is None)
    finally:
        srv_a.shutdown()
        srv_b.shutdown()


MANIFEST = """\
version: 1
engagement: test
scope: scope.yaml
defaults:
  headers:
    X-Default: one
targets:
  - name: api
    url: https://api.example.test
    auth:
      type: bearer
      token_env: API_TOKEN
    roles:
      owner:
        auth:
          type: cookie
          cookie_env: OWNER_COOKIE
      tester:
        auth:
          type: bearer
          token_env: TESTER_TOKEN
"""


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    old = {key: os.environ.get(key) for key in
           ("API_TOKEN", "OWNER_COOKIE", "TESTER_TOKEN")}
    try:
        os.environ["API_TOKEN"] = "api-token"
        os.environ["OWNER_COOKIE"] = "owner=abc"
        os.environ["TESTER_TOKEN"] = "tester-token"
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "scope.yaml").write_text(
                "engagement: test\nin_scope:\n  - 'api.example.test'\n")
            path = d / "targets.yaml"
            path.write_text(MANIFEST)
            m = T.Manifest.load(path)
            check("load/urls", m.urls() == ["https://api.example.test"])
            check("single target bearer token", m.auth_token() == "api-token")
            ids = m.identities()["identities"]
            check("role identities",
                  ids["owner"]["headers"].get("Cookie") == "owner=abc" and
                  ids["tester"]["headers"].get("Authorization") == "Bearer tester-token" and
                  ids["owner"]["headers"].get("X-Default") == "one")
            errors, warnings = m.validate()
            check("validation passes with env", not errors)
            out = d / "identities.json"
            m.write_identities(out)
            check("identities file",
                  json.loads(out.read_text())["identities"]["tester"]["headers"]
                  ["Authorization"] == "Bearer tester-token" and
                  stat.S_IMODE(out.stat().st_mode) == 0o600)

            rc = T._main(["--manifest", str(path), "--validate", "--urls", "--json"])
            check("targets CLI", rc == 0)

            del os.environ["TESTER_TOKEN"]
            errors2, _ = m.validate()
            check("missing env is an error", any("TESTER_TOKEN" in e or
                                                 "missing token" in e
                                                 for e in errors2))

            # Multiple targets with different auth modes warn.
            multi = d / "multi.yaml"
            multi.write_text(
                "version: 1\nscope: scope.yaml\ntargets:\n"
                "  - name: a\n    url: https://a.example.test\n"
                "    auth: {type: bearer, token_env: API_TOKEN}\n"
                "  - name: b\n    url: https://b.example.test\n"
                "    auth: {type: cookie, cookie_env: OWNER_COOKIE}\n")
            mm = T.Manifest.load(multi)
            errors3, warnings3 = mm.validate()
            check("multi-auth warning",
                  not errors3 and any("different auth" in w for w in warnings3))

            bad = d / "bad.yaml"
            bad.write_text(
                "version: 1\ntargets:\n"
                "  - name: bad\n    url: https://bad.example.test\n"
                "    headers:\n      Host: evil.example\n")
            errors4, _ = T.Manifest.load(bad).validate()
            check("transport header rejected",
                  any("transport header not allowed" in e for e in errors4))
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    origin_checks(check)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
