#!/usr/bin/env python3
"""Behavioural tests for modules/protocol_depth.py framing and gating."""
import contextlib
import io
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.protocol_depth as P  # noqa: E402

captured = []
P.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url, detail, evidence))


def varint(value):
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def length_delimited(field, payload):
    return bytes([(field << 3) | 2]) + varint(len(payload)) + payload


SERVICES = ["echo.Echo", "admin.AdminService"]
list_services = b"".join(
    length_delimited(1, length_delimited(1, name.encode()))
    for name in SERVICES)
RESPONSE = length_delimited(6, list_services)
GRPC_BODY = b"\x00" + len(RESPONSE).to_bytes(4, "big") + RESPONSE

MODE = {"dav_auth": False, "http2": False, "posts": 0}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", ctype="text/plain", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(200, b"", "text/plain",
                   {"Allow": "OPTIONS, GET, PROPFIND, MKCOL, PUT",
                    "DAV": "1, 2"})

    def do_PROPFIND(self):
        if MODE["dav_auth"] and not self.headers.get("Authorization"):
            self._send(401, b"auth required")
            return
        self._send(207, b"<D:multistatus xmlns:D='DAV:'/>", "application/xml")

    def do_GET(self):
        extra = {"Alt-Svc": 'h2=":443"; ma=3600'} if MODE["http2"] else {}
        self._send(200, b"ok", "text/plain", extra)

    def do_POST(self):
        MODE["posts"] += 1
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if "grpc" in str(self.headers.get("Content-Type", "")):
            self._send(200, GRPC_BODY, "application/grpc-web+proto",
                       {"grpc-status": "0"})
        else:
            self._send(200, raw or b"ok", "text/plain")


def run_case(name, fn, check):
    captured.clear()
    MODE.update({"dav_auth": False, "http2": False, "posts": 0})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fn(url)
    except Exception as exc:  # noqa: BLE001
        print(f"  exception: {exc!r}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = []

    def manual(name, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")

    manual("reflection request is list_services field 7",
           P.reflection_request() == b"\x00\x00\x00\x00\x02\x3a\x00")
    manual("protobuf service extraction",
           P.grpc_service_names(RESPONSE) == SERVICES)

    results.append(run_case(
        "gRPC-Web reflection lists services -> HIGH",
        lambda url: P.test_grpc_web(url, requests.Session()),
        lambda c: any(s == "HIGH" and "gRPC-Web reflection" in t
                      for s, t, *_ in c) and
        any("admin.AdminService" in str(item) for item in c)))

    def no_auth_dav(url):
        session = requests.Session()
        session.headers["Authorization"] = "Bearer test"
        P.probe_webdav_authz(url, session)

    results.append(run_case(
        "WebDAV listing without authentication -> CRITICAL", no_auth_dav,
        lambda c: any(s == "CRITICAL" and "without authentication" in t
                      for s, t, *_ in c)))

    def auth_dav(url):
        MODE["dav_auth"] = True
        session = requests.Session()
        session.headers["Authorization"] = "Bearer test"
        P.probe_webdav_authz(url, session)

    results.append(run_case(
        "WebDAV requiring auth: no CRITICAL", auth_dav,
        lambda c: any("listing" in t.lower() for _, t, *_ in c) and
        not any(s == "CRITICAL" for s, *_ in c)))

    results.append(run_case(
        "SMTP probe is fully gated by default",
        lambda url: P.probe_smtp_injection(url, requests.Session()),
        lambda c: len(c) == 0))

    results.append(run_case(
        "SMTP opt-in echoes canary -> HIGH",
        lambda url: P.probe_smtp_injection(url, requests.Session(),
                                           allow_email=True,
                                           canary="abc123"),
        lambda c: any(s == "HIGH" and "SMTP header injection" in t
                      for s, t, *_ in c)))

    def http2(url):
        MODE["http2"] = True
        P.probe_http2_surface(url, requests.Session())

    results.append(run_case(
        "HTTP/2 advertised -> INFO surface only", http2,
        lambda c: any(s == "INFO" and "Alt-Svc" in t for s, t, *_ in c)))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
