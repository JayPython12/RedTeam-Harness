#!/usr/bin/env python3
"""HAR capture writes redacted request/response exchanges."""
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import requests
import scope
from scope import Scope, install_guard


class H(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, ctype="application/json"):
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._send('{"ok": true}')

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        self._send('{"created": true}')


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    with tempfile.TemporaryDirectory() as d:
        cfg = f"{d}/scope.yaml"
        har = f"{d}/capture.har"
        with open(cfg, "w") as fh:
            fh.write('engagement: har-test\nin_scope: ["127.0.0.1"]\n'
                     'allow_private: true\n')
        install_guard(Scope.load(cfg))
        scope.set_har(har)
        session = requests.Session()
        session.get(base + "/hello?token=supersecret",
                    headers={"Authorization": "Bearer abc123",
                             "Cookie": "sid=secret"}, timeout=5)
        session.post(base + "/login",
                     json={"username": "u", "password": "hunter2"},
                     headers={"X-Api-Key": "key123"}, timeout=5)
        count = scope.write_har()
        raw = open(har).read()
        doc = json.loads(raw)
        entries = doc["log"]["entries"]

    url = entries[0]["request"]["url"]
    headers = {h["name"].lower(): h["value"]
               for h in entries[0]["request"]["headers"]}
    query = {q["name"]: q["value"]
             for q in entries[0]["request"]["queryString"]}
    body = entries[1]["request"].get("postData", {}).get("text", "")
    checks = {
        "entry count": count == 2 and len(entries) == 2,
        "url redacted": "supersecret" not in url
                        and "[REDACTED]" in url,
        "query redacted": query.get("token") == "[REDACTED]",
        "auth header redacted": headers.get("authorization") == "[REDACTED]",
        "cookie header redacted": headers.get("cookie") == "[REDACTED]",
        "api key redacted": "key123" not in raw,
        "body secret redacted": "hunter2" not in body
                                and "[REDACTED]" in body,
        "bearer absent": "abc123" not in raw,
        "response captured": entries[0]["response"]["status"] == 200
                             and "ok" in entries[0]["response"]["content"]["text"],
    }
    for name, ok in checks.items():
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    srv.shutdown()
    ok = all(checks.values())
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
