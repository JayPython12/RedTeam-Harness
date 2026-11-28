#!/usr/bin/env python3
"""Behavioural test for discover_http.py."""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))

HTML = (b"<html><body>"
        b"<a href='/home'>home</a>"
        b"<form action='/submit' method='post'></form>"
        b"<script src='/app.js'></script>"
        b"<a href='https://external.example/x'>ext</a>"
        b"</body></html>")
JS = b'fetch("/api/orders"); axios.get("/api/users/1"); const x="/static/logo.svg";'
SPEC = {"paths": {"/api/v1/items": {}, "/api/v1/items/{id}": {}}}
SITEMAP = b"<urlset><url><loc>https://host/sitemap-page</loc></url></urlset>"
SCHEMA = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "types": [
        {"name": "Query", "kind": "OBJECT",
         "fields": [{"name": "me"}, {"name": "user"}]},
        {"name": "Mutation", "kind": "OBJECT",
         "fields": [{"name": "deleteUser"}]},
    ]}}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype="application/json", status=200):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/":
            self._send(HTML, "text/html")
        elif p == "/app.js":
            self._send(JS, "application/javascript")
        elif p == "/openapi.json":
            self._send(json.dumps(SPEC).encode())
        elif p == "/sitemap.xml":
            self._send(SITEMAP, "application/xml")
        elif p == "/robots.txt":
            self._send(b"User-agent: *\nDisallow: /private\n", "text/plain")
        else:
            self._send(b"{}")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        if self.path.split("?")[0] == "/graphql":
            self._send(json.dumps(SCHEMA).encode())
        else:
            self._send(b"{}")


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    with tempfile.TemporaryDirectory() as d:
        p = subprocess.run([sys.executable, os.path.join(HERE, "discover_http.py"),
                            "-t", base, "-o", d],
                           capture_output=True, text=True, timeout=90)
        endpoints = open(os.path.join(d, "endpoints.txt")).read().split()
        authz = json.load(open(os.path.join(d, "authz.json")))
        gql = json.load(open(os.path.join(d, "graphql_fields.json"))) \
            if os.path.exists(os.path.join(d, "graphql_fields.json")) else {}

        want = {"/home", "/submit", "/api/orders", "/api/users/1",
                "/api/v1/items", "/api/v1/items/{id}", "/graphql", "/private"}
        missing = sorted(want - set(endpoints))
        excluded = ("/app.js" not in endpoints
                    and not any("external.example" in e for e in endpoints))
        authz_ok = (isinstance(authz.get("requests"), list)
                    and all("path" in r and "expect" in r
                            for r in authz["requests"]))
        gql_ok = ("user" in (gql.get("queries") or [])
                  and "deleteUser" in (gql.get("mutations") or []))
        ok = (p.returncode == 0 and not missing and excluded
              and authz_ok and gql_ok)
        print(f"[{'PASS' if ok else 'FAIL'}] discovery: missing={missing} "
              f"static_excluded={excluded} authz={authz_ok} graphql={gql_ok}")
    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
