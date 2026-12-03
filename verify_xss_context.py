#!/usr/bin/env python3
"""Behavioural test for context-aware XSS (modules/xss_context.py)."""
import contextlib
import html
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.xss_context as X
importlib.reload(X)

MODE = "html"
REQUESTS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, ctype, body):
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        REQUESTS.append((self.command, self.path))
        q = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "").get("q", [""])[0]
        if MODE == "attr":
            return self._send("text/html", f'<input value="{q}">')
        if MODE == "comment":
            return self._send("text/html", f"<!-- {q} -->")
        if MODE == "safe":
            return self._send("text/html", f"<div>{html.escape(q)}</div>")
        if MODE == "json":
            return self._send("application/json", json.dumps({"q": q}))
        if MODE == "markdown":
            return self._send("text/html", f"<div>{q}</div>")
        return self._send("text/html", f"<html><body><div>{q}</div></body></html>")

    def do_POST(self):
        REQUESTS.append((self.command, self.path))
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode()
        q = parse_qs(body).get("q", [""])[0]
        return self._send("text/html", f"<html><body><div>{q}</div></body></html>")


def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def run_case(name, mode, endpoints, browser, confirm, check):
    global MODE
    MODE = mode
    X.FINDINGS.clear()
    X._SEEN.clear()
    REQUESTS.clear()
    srv, base = server()
    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/xss.json"
        json.dump({"confirm": confirm, "allow_payload": confirm,
                   "allow_state_change": True, "browser": browser,
                   "max_payloads": 4, "endpoints": endpoints}, open(cfg, "w"))
        scope = f"{d}/scope.yaml"
        open(scope, "w").write('engagement: xss-test\nin_scope: ["127.0.0.1"]\n')
        from scope import Scope, install_guard
        install_guard(Scope.load(scope))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = X.run([base], xss_context=cfg)
        finally:
            srv.shutdown()
    ok = check(findings)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(findings)} findings")
    return ok


def classify_cases():
    cases = [
        ("html", "<div>MARK</div>", "html_text"),
        ("attr double", '<input value="MARK">', "attr_double"),
        ("attr single", "<input value='MARK'>", "attr_single"),
        ("attr unquoted", "<input value=MARK>", "attr_unquoted"),
        ("comment", "<!-- MARK -->", "comment"),
        ("tag block", "<title>MARK</title>", "tag_block"),
        ("script block", "<script>var a=1; MARK</script>", "script_block"),
        ("js single", "<script>var a='MARK';</script>", "js_single"),
        ("js double", '<script>var a="MARK";</script>', "js_double"),
        ("js template", "<script>var a=`MARK`;</script>", "js_template"),
        ("url attr", '<a href="MARK">x</a>', "url_attr"),
        ("xml", "<?xml version='1.0'?><x>MARK</x>", "xml"),
    ]
    ok = True
    for label, text, expected in cases:
        ctx = X.classify(text.replace("MARK", "m123"), "m123")
        got = ctx["context"] if ctx else None
        if got != expected:
            ok = False
            print(f"  [FAIL] {label}: expected {expected}, got {got}")
    print(f"[{'PASS' if ok else 'FAIL'}] context classifier ({len(cases)} cases)")
    return ok


def browser_available():
    try:
        from playwright.sync_api import sync_playwright
        launch = {"headless": True,
                  "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
        chrome = os.environ.get("CHROME_PATH") or "/usr/bin/google-chrome"
        if os.path.exists(chrome):
            launch["executable_path"] = chrome
        with sync_playwright() as p:
            b = p.chromium.launch(**launch)
            b.close()
        return True
    except Exception:  # noqa: BLE001
        return False


def run_cli():
    global MODE
    MODE = "html"
    srv, base = server()
    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/xss.json"
        scope = f"{d}/scope.yaml"
        out = f"{d}/out"
        json.dump({"confirm": True, "allow_payload": True, "browser": False,
                   "endpoints": [{"method": "GET", "path": "/reflect",
                                  "param": "q"}]}, open(cfg, "w"))
        open(scope, "w").write('engagement: xss-cli\nin_scope: ["127.0.0.1"]\n')
        proc = subprocess.run(
            [sys.executable, "harness.py", "-t", base, "--scope", scope,
             "--xss-context", cfg, "--modules", "xss_context",
             "--max-rps", "20", "--module-timeout", "60", "-o", out],
            capture_output=True, text=True, timeout=180, cwd=".")
        import glob
        data = []
        for path in glob.glob(f"{out}/reports/findings_*.json"):
            data.extend(json.load(open(path)))
        ok = (proc.returncode == 0
              and any(f.get("module") == "xss_context" for f in data))
        if not ok:
            print((proc.stdout or "")[-700:])
            print((proc.stderr or "")[-300:])
    srv.shutdown()
    print(f"[{'PASS' if ok else 'FAIL'}] CLI dispatch --xss-context")
    return ok


def main():
    endpoints_get = [{"method": "GET", "path": "/reflect", "param": "q"}]
    results = [classify_cases()]
    results.append(run_case(
        "html body -> candidate (no browser)", "html", endpoints_get, False, True,
        lambda f: len(f) == 1 and f[0]["severity"] == "MEDIUM"
        and "html_text" in f[0]["title"] and f[0]["confidence"] == "candidate"))
    results.append(run_case(
        "attribute -> attribute breakout payload", "attr", endpoints_get, False, True,
        lambda f: len(f) == 1 and "attr_double" in f[0]["title"]))
    results.append(run_case(
        "comment -> comment breakout payload", "comment", endpoints_get, False, True,
        lambda f: len(f) == 1 and "comment" in f[0]["title"]))
    results.append(run_case(
        "escaped output -> no finding", "safe", endpoints_get, False, True,
        lambda f: len(f) == 0))
    results.append(run_case(
        "JSON response -> not executable", "json", endpoints_get, False, True,
        lambda f: len(f) == 0))
    results.append(run_case(
        "forced Markdown context", "markdown",
        [{"method": "GET", "path": "/reflect", "param": "q",
          "context": "markdown"}], False, True,
        lambda f: len(f) == 1 and "markdown" in f[0]["title"]))
    results.append(run_case(
        "POST form reflection -> candidate", "html",
        [{"method": "POST", "path": "/reflect", "param": "q", "transport": "form"}],
        False, True,
        lambda f: len(f) == 1 and f[0]["severity"] == "MEDIUM"))
    results.append(run_case(
        "gate off -> zero requests", "html", endpoints_get, False, False,
        lambda f: len(f) == 0 and not REQUESTS))

    if browser_available():
        results.append(run_case(
            "browser confirmation -> HIGH confirmed", "html", endpoints_get, True, True,
            lambda f: len(f) == 1 and f[0]["severity"] == "HIGH"
            and f[0]["confidence"] == "confirmed"))
    else:
        print("[SKIP] browser confirmation (Chrome/Playwright unavailable)")

    results.append(run_cli())

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
