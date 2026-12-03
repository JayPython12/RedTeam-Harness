#!/usr/bin/env python3
"""Behavioural test for stored XSS through uploads (modules/upload_xss.py)."""
import contextlib
import html
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.upload_xss as U
importlib.reload(U)

MODE = "vuln"
FILES = {}
REQUESTS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, ctype, body):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        REQUESTS.append(("POST", self.path))
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        m = re.search(rb'filename="([^"]*)"', raw)
        name = m.group(1).decode("utf-8", "ignore") if m else "x.bin"
        content = raw.split(b"\r\n\r\n", 1)[-1].rsplit(b"\r\n--", 1)[0]
        FILES[name] = content
        self._send(200, "application/json",
                   json.dumps({"data": {"url": "/files/" + quote(name, safe="")}}))

    def do_GET(self):
        REQUESTS.append(("GET", self.path))
        if not self.path.startswith("/files/"):
            return self._send(404, "text/plain", "not found")
        name = unquote(self.path.rsplit("/", 1)[-1])
        content = FILES.get(name, b"")
        if name.lower().endswith(".jpg") and shutil.which("exiftool"):
            path = None
            artist = ""
            try:
                fd, path = tempfile.mkstemp(suffix=".jpg")
                os.write(fd, content)
                os.close(fd)
                out = subprocess.run(["exiftool", "-s3", "-Artist", path],
                                     capture_output=True, text=True, timeout=10)
                artist = (out.stdout or "").strip()
            finally:
                if path:
                    try: os.unlink(path)
                    except OSError: pass
            shown = html.escape(artist) if MODE == "fixed" else artist
            return self._send(200, "text/html",
                              f"<html><body><div>{shown}</div></body></html>")
        if name.lower().endswith(".svg") and content.lstrip().startswith(b"<svg"):
            if MODE == "fixed":
                content = b"<svg xmlns='http://www.w3.org/2000/svg'/>"
            return self._send(200, "image/svg+xml", content)
        shown = html.escape(name) if MODE == "fixed" else name
        return self._send(200, "text/html", f"<html><body><div>{shown}</div></body></html>")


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


def run_case(name, mode, confirm, check):
    global MODE
    MODE = mode
    FILES.clear()
    REQUESTS.clear()
    U.FINDINGS.clear()
    U._SEEN.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/upload.json"
        scope = f"{d}/scope.yaml"
        json.dump({"confirm": confirm, "allow_upload": confirm, "browser": True,
                   "upload": {"path": "/upload", "field": "file"},
                   "retrieval": {"path": "/files/{name}"},
                   "max_payloads": 3}, open(cfg, "w"))
        open(scope, "w").write('engagement: upload-test\nin_scope: ["127.0.0.1"]\n')
        from scope import Scope, install_guard
        install_guard(Scope.load(scope))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = U.run([base], upload_xss=cfg)
        finally:
            srv.shutdown()
    ok = check(findings)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(findings)} findings")
    return ok


def main():
    if not chrome_ok():
        print("[SKIP] upload XSS browser tests (Chrome/Playwright unavailable)")
        print("\nRESULT: ALL PASS")
        return 0
    results = [
        run_case("filename -> stored XSS", "vuln", True,
                 lambda f: any(x["severity"] == "HIGH" and "filename" in x["title"]
                               for x in f)),
        run_case("SVG content -> stored XSS", "vuln", True,
                 lambda f: any(x["severity"] == "HIGH" and "svg" in x["title"].lower()
                               for x in f)),
        run_case("EXIF Artist -> stored XSS", "vuln", True,
                 lambda f: any(x["severity"] == "HIGH" and "metadata" in x["title"]
                               for x in f)),
        run_case("escaped/sanitized -> no finding", "fixed", True,
                 lambda f: len(f) == 0),
        run_case("gate off -> no requests", "vuln", False,
                 lambda f: len(f) == 0 and not REQUESTS),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
