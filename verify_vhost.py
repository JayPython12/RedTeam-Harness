#!/usr/bin/env python3
"""Behavioural tests for active virtual-host discovery (local only)."""
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, ".")
import modules.vhost as V


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "")
        if host.startswith("admin."):
            body = b"<html><title>Admin</title>ADMIN PANEL</html>"
        else:
            body = b"<html><title>Baseline</title>baseline</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        V.FINDINGS.clear()
        V._SEEN.clear()
        findings = V.run(["http://127.0.0.1:%d/" % port],
                         vhost={"url": "http://127.0.0.1:%d/" % port,
                                "hostnames": ["admin.example.com",
                                              "other.example.com"],
                                "output_dir": tmp, "timeout": 2})
        results.append(check(
            "different vhost is reported",
            any(f["title"] == "Virtual host responds differently" and
                f["url"] == "admin.example.com" for f in findings)))
        results.append(check(
            "same vhost is not reported",
            not any(f["url"] == "other.example.com" for f in findings)))
        out = Path(tmp) / f"vhost_127.0.0.1.json"
        data = json.loads(out.read_text()) if out.exists() else {}
        results.append(check(
            "vhost JSON inventory written",
            "admin.example.com" in (data.get("candidates") or {}) and
            "other.example.com" not in (data.get("candidates") or {})))
        results.append(check(
            "inventory finding written",
            any(f["title"] == "Virtual host inventory" for f in findings)))
    srv.shutdown()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
