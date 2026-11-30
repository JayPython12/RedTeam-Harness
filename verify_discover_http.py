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
PAGE = b""
SITEMAP = b""
PROTECTED = False

HTML = (b"<html><body>"
        b"<a href='/home'>home</a>"
        b"<form action='/submit' method='post'></form>"
        b"<script src='/app.js'></script>"
        b"<script>fetch('/api/inline',{method:'PUT'});</script>"
        b"<a href='https://external.example/x'>ext</a>"
        b"</body></html>")
JS = (b'fetch("/api/orders",{method:"POST",body:JSON.stringify({itemId:1,qty:2})});'
      b'axios.get("/api/users/1");'
      b'axios.post("/api/users",{email:"a",name:"b"});'
      b'xhr.open("DELETE","/api/items/1");'
      b'const a="/static/logo.svg"; const chunk="/static/js/chunk1.js";'
      b'const b="/_next/static/chunk.js";'
      b'const c="/../etc/passwd"; const d="/_head";')
CHUNK1 = b'fetch("/api/from-chunk"); fetch("/api/from-chunk2",{method:"PATCH"});'
MANIFEST = b'{"files":{"main.js":"/static/js/manifest-chunk.js"}}'
MANIFEST_JS = b'fetch("/api/from-manifest");' 
SPEC = {"paths": {"/api/v1/items": {}, "/api/v1/items/{id}": {}}}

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
        if PROTECTED and "session=ok" not in (self.headers.get("Cookie") or ""):
            self._send(b'{"error":"unauthorized"}', "application/json", 401)
            return
        if p == "/":
            self._send(PAGE, "text/html")
        elif p == "/app.js":
            self._send(JS, "application/javascript")
        elif p == "/static/js/chunk1.js":
            self._send(CHUNK1, "application/javascript")
        elif p == "/asset-manifest.json":
            self._send(MANIFEST, "application/json")
        elif p == "/static/js/manifest-chunk.js":
            self._send(MANIFEST_JS, "application/javascript")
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
    global PAGE, SITEMAP
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    PAGE = HTML + (f"<a href='//127.0.0.1:{port}/proto'>p</a>"
                   f"<a href='//external.example/y'>e</a>").encode()
    SITEMAP = (f"<urlset><loc>http://127.0.0.1:{port}/sitemap-page</loc>"
               f"<loc>https://www.sitemaps.org/schemas/sitemap/0.9</loc>"
               f"</urlset>").encode()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    with tempfile.TemporaryDirectory() as d:
        p = subprocess.run([sys.executable, os.path.join(HERE, "discover_http.py"),
                            "-t", base, "-o", d],
                           capture_output=True, text=True, timeout=90)
        endpoints = set(open(os.path.join(d, "endpoints.txt")).read().split())
        authz = json.load(open(os.path.join(d, "authz.json")))
        gql_path = os.path.join(d, "graphql_fields.json")
        gql = json.load(open(gql_path)) if os.path.exists(gql_path) else {}
        routes = json.load(open(os.path.join(d, "routes.json")))["routes"]
        rmap = {(r["method"], r["path"]): r for r in routes}

        want = {"/home", "/submit", "/proto", "/api/orders", "/api/users/1",
                "/api/v1/items", "/api/v1/items/{id}", "/graphql", "/private",
                "/sitemap-page"}
        missing = sorted(want - endpoints)
        bad = [e for e in endpoints
               if e.startswith(("/_next", "/../")) or e in ("/_head",)
               or "external.example" in e or "sitemaps.org" in e
               or e.endswith((".js", ".svg", ".json"))]
        authz_ok = (isinstance(authz.get("requests"), list)
                    and all("path" in r and "expect" in r
                            for r in authz["requests"]))
        gql_ok = ("user" in (gql.get("queries") or [])
                  and "deleteUser" in (gql.get("mutations") or []))
        route_checks = [
            ("POST", "/api/orders") in rmap
            and {"itemId", "qty"} <= set(rmap[("POST", "/api/orders")]["params"]),
            ("GET", "/api/users/1") in rmap,
            ("POST", "/api/users") in rmap
            and {"email", "name"} <= set(rmap[("POST", "/api/users")]["params"]),
            ("DELETE", "/api/items/1") in rmap,
            ("PATCH", "/api/from-chunk2") in rmap,
            ("GET", "/api/from-manifest") in rmap,
            ("PUT", "/api/inline") in rmap,
            "/api/from-chunk" in endpoints,
        ]
        routes_ok = all(route_checks)
        if not routes_ok:
            print("   route checks:", route_checks)
            print("   routes:", sorted(rmap))
        ok = (p.returncode == 0 and not missing and not bad
              and authz_ok and gql_ok and routes_ok)
        print(f"[{'PASS' if ok else 'FAIL'}] discovery: missing={missing} "
              f"junk={bad[:4]} authz={authz_ok} graphql={gql_ok} "
              f"routes={routes_ok}")

        # authenticated discovery
        global PROTECTED
        PROTECTED = True
        id_path = os.path.join(d, "ids.json")
        with open(id_path, "w") as fh:
            json.dump({"identities": {"owner": {"cookies": {"session": "ok"}}}}, fh)
        d2 = os.path.join(d, "authed")
        p2 = subprocess.run([sys.executable, os.path.join(HERE, "discover_http.py"),
                             "-t", base, "-o", d2, "--identities", id_path],
                            capture_output=True, text=True, timeout=90)
        authed = set(open(os.path.join(d2, "endpoints.txt")).read().split()) \
            if os.path.exists(os.path.join(d2, "endpoints.txt")) else set()
        authed_ok = p2.returncode == 0 and "/home" in authed
        print(f"[{'PASS' if authed_ok else 'FAIL'}] authenticated discovery: "
              f"endpoints={len(authed)}")
        ok = ok and authed_ok
    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
