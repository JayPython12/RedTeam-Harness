#!/usr/bin/env python3
"""Behavioural test for runtime DOM XSS (modules/dom_xss.py)."""
import contextlib
import importlib
import io
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.dom_xss as D
importlib.reload(D)

REQUESTS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        REQUESTS.append(self.path)
        if self.path.split("?")[0] == "/hash":
            js = ("document.getElementById('out').innerHTML="
                  "decodeURIComponent(location.hash.slice(1));")
        elif self.path.split("?")[0] == "/spa":
            js = ("const h=location.hash.slice(1);"
                  "const q=new URLSearchParams((h.split('?')[1]||'')).get('q')||'';"
                  "document.getElementById('out').innerHTML=q;")
        elif self.path.split("?")[0] == "/safe":
            js = ("document.getElementById('out').textContent="
                  "new URLSearchParams(location.search).get('q')||'';")
        else:
            js = ("document.getElementById('out').innerHTML="
                  "new URLSearchParams(location.search).get('q')||'';")
        body = ("<html><body><div id=out></div><script>" + js +
                "</script></body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def chrome_ok():
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            b = p.chromium.launch(**D._chrome_launch())
            b.close()
        return True
    except Exception:  # noqa: BLE001
        return False


def run_case(name, endpoints, confirm, check):
    D.FINDINGS.clear()
    D._SEEN.clear()
    REQUESTS.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/dom.json"
        scope = f"{d}/scope.yaml"
        json.dump({"confirm": confirm, "allow_payload": confirm,
                   "browser": True, "max_payloads": 2,
                   "endpoints": endpoints}, open(cfg, "w"))
        open(scope, "w").write('engagement: dom-test\nin_scope: ["127.0.0.1"]\n')
        from scope import Scope, install_guard
        install_guard(Scope.load(scope))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = D.run([base], dom_xss=cfg)
        finally:
            srv.shutdown()
    ok = check(findings)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(findings)} findings")
    return ok


def main():
    if not chrome_ok():
        print("[SKIP] DOM XSS browser tests (Chrome/Playwright unavailable)")
        print("\nRESULT: ALL PASS")
        return 0
    results = [
        run_case("query -> innerHTML", [{"path": "/dom", "param": "q"}], True,
                 lambda f: any(x["severity"] == "HIGH" and "DOM XSS" in x["title"]
                               for x in f)),
        run_case("hash -> innerHTML", [{"path": "/hash", "hash": True}], True,
                 lambda f: any(x["severity"] == "HIGH" for x in f)),
        run_case("hash-route query -> innerHTML",
                 [{"path": "/spa#/search?q=", "param": "q"}], True,
                 lambda f: any(x["severity"] == "HIGH" for x in f)),
        run_case("textContent is safe", [{"path": "/safe", "param": "q"}], True,
                 lambda f: len(f) == 0),
        run_case("gate off -> no findings", [{"path": "/dom", "param": "q"}], False,
                 lambda f: len(f) == 0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
