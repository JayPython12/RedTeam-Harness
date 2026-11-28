#!/usr/bin/env python3
"""Behavioural tests for modules/ssrf_proof.py (metadata credential proof)."""
import contextlib
import importlib
import io
import json
import sys
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.ssrf_proof as S  # noqa: E402
importlib.reload(S)

captured = []
S.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "fixed"
META = {"port": 0}


class Metadata(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if "iam/security-credentials" in self.path:
            body = json.dumps({
                "Code": "Success",
                "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
                "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "Token": "FwoGZXIvYXdzEBYaDH".ljust(40, "X"),
            }).encode()
        elif "instance-id" in self.path:
            body = b"i-0123456789abcdef0"
        else:
            body = b"no"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Target(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        url = (qs.get("url") or [""])[0]
        parsed = urlparse(url)
        if MODE == "fixed" and (parsed.port == META["port"]
                                or "169.254" in url or "metadata" in url):
            self._send(403, b"blocked")
            return
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                self._send(200, r.read())
        except Exception as e:  # noqa: BLE001
            self._send(502, str(e).encode())

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_case(name, mode, check):
    global MODE
    MODE = mode
    captured.clear()
    meta = ThreadingHTTPServer(("127.0.0.1", 0), Metadata)
    META["port"] = meta.server_address[1]
    threading.Thread(target=meta.serve_forever, daemon=True).start()
    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()

    cfg = {"confirm": True, "clouds": ["aws"],
           "metadata_base": f"http://127.0.0.1:{meta.server_address[1]}",
           "requests": [{"method": "GET", "path": "/api/fetch", "param": "url"}]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            S.run([f"http://127.0.0.1:{target.server_address[1]}"], ssrf=path)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        meta.shutdown()
        target.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("fixed: metadata host blocked -> 0", "fixed",
                 lambda c: len(c) == 0),
        run_case("vuln: IMDS credentials extracted -> CRITICAL", "vulnerable",
                 lambda c: any(s == "CRITICAL" and "cloud credential" in t
                               for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
