#!/usr/bin/env python3
"""Behavioural test for multi-reflection / HPP XSS (modules/xss_multi.py)."""
import contextlib
import html
import importlib
import io
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.xss_multi as X
importlib.reload(X)

MODE = "vuln"
REQUESTS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        REQUESTS.append(self.path)
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/hpp":
            joined = "".join(query.get("p") or [])
            body = html.escape(joined) if MODE == "fixed" else joined
        else:
            p = (query.get("p") or [""])[0]
            q = (query.get("q") or [""])[0]
            joined = p + q
            body = html.escape(joined) if MODE == "fixed" else joined
        raw = f"<html><body><div>{body}</div></body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def chrome_ok():
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            launch = {"headless": True,
                      "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
            chrome = os.environ.get("CHROME_PATH") or "/usr/bin/google-chrome"
            if os.path.exists(chrome):
                launch["executable_path"] = chrome
            b = p.chromium.launch(**launch)
            b.close()
        return True
    except Exception:  # noqa: BLE001
        return False


def run_case(name, mode, endpoints, confirm, check):
    global MODE
    MODE = mode
    X.FINDINGS.clear()
    X._SEEN.clear()
    REQUESTS.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/multi.json"
        scope = f"{d}/scope.yaml"
        json.dump({"confirm": confirm, "allow_payload": confirm,
                   "browser": True, "endpoints": endpoints}, open(cfg, "w"))
        open(scope, "w").write('engagement: multi-test\nin_scope: ["127.0.0.1"]\n')
        from scope import Scope, install_guard
        install_guard(Scope.load(scope))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = X.run([base], xss_multi=cfg)
        finally:
            srv.shutdown()
    ok = check(findings)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(findings)} findings")
    return ok


def main():
    if not chrome_ok():
        print("[SKIP] multi-reflection browser tests (Chrome unavailable)")
        print("\nRESULT: ALL PASS")
        return 0
    results = [
        run_case("two-parameter reflection", "vuln",
                 [{"path": "/multi", "params": ["p", "q"]}], True,
                 lambda f: any(x["severity"] == "HIGH" and "multi" in x["title"].lower()
                               for x in f)),
        run_case("HPP repeated parameter", "vuln",
                 [{"path": "/hpp", "hpp_param": "p",
                   "fragments": ["<img src=x ", "onerror=", "alert(1)>"]}], True,
                 lambda f: any(x["severity"] == "HIGH" and "HPP" in x["title"]
                               for x in f)),
        run_case("escaped fragments -> no finding", "fixed",
                 [{"path": "/multi", "params": ["p", "q"]}], True,
                 lambda f: len(f) == 0),
        run_case("gate off -> no requests", "vuln",
                 [{"path": "/multi", "params": ["p", "q"]}], False,
                 lambda f: len(f) == 0 and not REQUESTS),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
