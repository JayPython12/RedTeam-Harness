#!/usr/bin/env python3
"""Behavioural tests for api-recon adaptations.

Covers spider_mpa.py, route-map / permission-tree helpers, discover_http
artifacts, and credential-free runtime stubbing/neutralisation.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scope as S  # noqa: E402
import runtime_harvest as R  # noqa: E402
import discover_http as D  # noqa: E402


SITE = {
    "/": (b"""<!doctype html><html><body>
<a href="/about">About</a>
<a href="/logout">Logout</a>
<a href="https://external.example/x">External</a>
<form action="/api/login" method="post">
  <input name="email"><input name="password">
</form>
<script>fetch('/api/items?page=1')</script>
</body></html>""", "text/html"),
    "/about": (b"""<html><body>
<a href="/">Home</a><a href="/contact">Contact</a>
<form action="/api/contact" method="post"><input name="msg"></form>
</body></html>""", "text/html"),
    "/contact": (b"<html><body>contact</body></html>", "text/html"),
    "/app.js": (b"""fetch('/api/items?page=1');
const m={1:"aabbcc",2:"ddeeff"};
const chunk="assets/lazy.js";""", "application/javascript"),
    "/api/items": (b'{"items":[]}', "application/json"),
}


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        body, ctype = SITE.get(path, SITE["/"])
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


SPA_HTML = b"""<!doctype html><html><body><div id="app">loading</div>
<script>
(async () => {
  if (!localStorage.getItem('token')) { location.href = '/login'; return; }
  const status = await (await fetch('/api/status')).json();
  if (status.code !== 0) { location.href = '/login'; return; }
  const menu = await (await fetch('/api/menu')).json();
  if (menu.code === 0 && menu.data.menu.length) {
    document.getElementById('app').textContent = menu.data.menu[0];
    await fetch('/api/modules/' + menu.data.menu[0]);
  }
})();
</script></body></html>"""


class SPA(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(200, SPA_HTML, "text/html")
        elif path == "/api/status":
            self._send(200, b'{"code":401,"message":"not logged in","data":null}')
        elif path == "/login":
            self._send(200, b"<html>login page</html>", "text/html")
        else:
            self._send(200, b'{"code":401,"message":"unauthorized"}')

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        self._send(200, b'{"ok":true}')


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    # ── MPA spider ───────────────────────────────────────────────
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        scope_file = d / "scope.yaml"
        scope_file.write_text(
            f"engagement: recon-test\nin_scope: ['127.0.0.1']\nmax_rps: 50\n")
        out = d / "spider"
        p = subprocess.run(
            [sys.executable, "spider_mpa.py", "-t", base, "-o", str(out),
             "--scope", str(scope_file), "--max", "20", "--depth", "3"],
            capture_output=True, text=True, timeout=60, cwd=HERE)
        forms = (out / "forms.txt").read_text() if (out / "forms.txt").is_file() else ""
        links = (out / "links.txt").read_text() if (out / "links.txt").is_file() else ""
        inline = (out / "api_inline.txt").read_text() if (out / "api_inline.txt").is_file() else ""
        spider_ok = (p.returncode == 0
                     and "POST /api/login  [email, password]" in forms
                     and "POST /api/contact  [msg]" in forms
                     and "/about" in links and "/contact" in links
                     and "/logout" not in links
                     and "external.example" not in links
                     and "/api/items" in inline)
        check("MPA spider forms/links/inline with destructive/external skips",
              spider_ok)
        if not spider_ok:
            print((p.stdout + p.stderr)[-800:], forms, links, inline)

        # ── Route map + permission tree ─────────────────────────
        jsdir = d / "js"
        jsdir.mkdir()
        (jsdir / "auth.js").write_text(
            'var o={DASHBOARD:"/dashboard",USERS:"/users"};\n'
            'var He=o.DASHBOARD;\n'
            't.userRouteAuth={MONITOR:{url:"/monitor",control:[He]},'
            'MONITOR_ALERT:{url:"/alert",control:[AUTH_ALERT]},'
            'THREAT:{url:He,control:[]}};\n'
            'var AUTH_ALERT=o.USERS;\n')
        (jsdir / "routes.js").write_text(
            'var routeMap={DASHBOARD:{name:"Dashboard",link:"/dashboard"},'
            'USERS:{name:"Users",link:"/users"}};')
        out2 = d / "recon"
        p1 = subprocess.run(
            [sys.executable, "extract_route_map.py", str(jsdir), str(out2)],
            capture_output=True, text=True, timeout=60, cwd=HERE)
        route_map = json.loads((out2 / "route_map.json").read_text()) \
            if (out2 / "route_map.json").is_file() else {}
        cfg = out2 / "config.json"
        cfg.write_text(json.dumps({"stubs": [{"match": "old", "body": {}}],
                                   "routes": ["/"]}))
        p2 = subprocess.run(
            [sys.executable, "build_perm_tree.py", str(jsdir), str(out2),
             "--role", "TEST_ADMIN"],
            capture_output=True, text=True, timeout=60, cwd=HERE)
        tree = json.loads((out2 / "permissions_tree.json").read_text()) \
            if (out2 / "permissions_tree.json").is_file() else []
        auth = json.loads((out2 / "userRouteAuth.json").read_text()) \
            if (out2 / "userRouteAuth.json").is_file() else {}
        codes = (out2 / "perm_codes_all.txt").read_text().split() \
            if (out2 / "perm_codes_all.txt").is_file() else []
        patched = json.loads(cfg.read_text()) if cfg.is_file() else {}
        top_codes = {node["code"] for node in tree}
        monitor = next((n for n in tree if n["code"] == "MONITOR"), {})
        monitor_children = {c["code"] for c in monitor.get("children") or []}
        tree_ok = (p1.returncode == 0 and p2.returncode == 0
                   and route_map.get("DASHBOARD", {}).get("link") == "/dashboard"
                   and auth.get("THREAT", {}).get("url") == "/dashboard"
                   and auth.get("MONITOR_ALERT", {}).get("url") == "/alert"
                   and "USERS" in auth.get("MONITOR_ALERT", {}).get("control", [])
                   and "MONITOR" in top_codes
                   and "MONITOR_ALERT" in monitor_children
                   and "USERS" in codes
                   and "DASHBOARD" in auth.get("MONITOR", {}).get("control", [])
                   and len(patched.get("stubs") or []) == 3
                   and patched["stubs"][0]["match"] == "permissions/all"
                   and "/dashboard" in (patched.get("routes") or []))
        check("route map + permission tree helper", tree_ok)
        if not tree_ok:
            print("p1", p1.returncode, p1.stdout, p1.stderr)
            print("p2", p2.returncode, p2.stdout, p2.stderr)
            print("route_map", route_map, "tree", tree, "auth", auth,
                  "codes", codes, "patched", patched)

        # ── discover_http artifact compatibility ────────────────
        dout = d / "discover"
        p3 = subprocess.run(
            [sys.executable, "discover_http.py", "-t", base, "-o", str(dout),
             "--scope", str(scope_file)],
            capture_output=True, text=True, timeout=90, cwd=HERE)
        names = {f.name for f in dout.iterdir()} if dout.exists() else set()
        params = json.loads((dout / "params_merged.json").read_text()) \
            if (dout / "params_merged.json").is_file() else []
        site_map = json.loads((dout / "site_map.json").read_text()) \
            if (dout / "site_map.json").is_file() else {}
        artifact_ok = (p3.returncode == 0
                       and {"api_static.txt", "routes.txt", "chunkmap.txt",
                            "param_candidates.json", "params_merged.json",
                            "site_map.json"} <= names
                       and any(row["path"] == "/api/items"
                               and "page" in row["fields"]
                               for row in params)
                       and "/home" not in (dout / "routes.txt").read_text())
        check("discover_http outputs api-recon artifacts", artifact_ok)
        if not artifact_ok:
            print("p3", p3.stdout, p3.stderr, names)

    srv.shutdown()

    # ── Runtime credential-free stubbing / neutralisation ───────
    spa = ThreadingHTTPServer(("127.0.0.1", 0), SPA)
    threading.Thread(target=spa.serve_forever, daemon=True).start()
    base2 = f"http://127.0.0.1:{spa.server_address[1]}"
    sc = S.Scope(in_scope=[f"127.0.0.1:{spa.server_address[1]}"])
    try:
        routes = R.harvest(base2, scope=sc, settle_ms=1000, config={
            "localStorage": {"token": "recon-token"},
            "neutralize": {"fields": ["code"], "success": 0,
                           "flags": {"success": True}},
            "stubs": [
                {"match": r"/api/menu$",
                 "body": {"code": 0, "data": {"menu": ["orders"]}}},
            ],
        })
    finally:
        try:
            S.uninstall_guard()
        except Exception:  # noqa: BLE001
            pass
        spa.shutdown()
    rset = {(r["method"], r["path"]) for r in routes}
    runtime_ok = (("GET", "/api/status") in rset
                  and ("GET", "/api/menu") in rset
                  and ("GET", "/api/modules/orders") in rset)
    check("runtime stubs + response neutralisation unlock module APIs",
          runtime_ok)
    if not runtime_ok:
        print("routes:", sorted(rset))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
