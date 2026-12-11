#!/usr/bin/env python3
"""Behavioural tests for modules/authz.py (BOLA / BFLA / auth bypass)."""
import contextlib
import importlib
import io
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.authz as A  # noqa: E402
importlib.reload(A)

captured = []
A.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "fixed"
POSTS = {"n": 0}

ORDERS = {"id": 1, "owner": "alice", "secret": "x"}
ADMIN = {"users": ["a", "b"]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _r(self):
        auth = self.headers.get("Authorization", "")
        path = self.path.split("?")[0]
        if path == "/":
            status, body = 200, {"ok": True}
        elif path == "/api/orders/1":
            if MODE in ("fixed", "write_fixed"):
                status = 200 if auth == "Bearer alice" else 403
            elif MODE in ("vulnerable", "write_vuln"):
                status = 200 if auth else 401
            elif MODE == "noauth":
                status = 200
            else:
                status = 403
            body = ORDERS if status == 200 else {"error": "denied"}
        elif path == "/api/admin/users":
            if MODE == "admin_vuln":
                status = 200 if auth else 401
            else:
                status = 200 if auth == "Bearer admin" else 403
            body = ADMIN if status == 200 else {"error": "denied"}
        elif path == "/api/shared/config":
            status = 200 if auth in ("Bearer alice", "Bearer bob") else 403
            body = {"setting": "same"} if status == 200 else {"error": "denied"}
        else:
            status, body = 404, {"error": "not found"}
        self._send(status, body)

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_HEAD = _r
    do_PATCH = do_PUT = _r

    def do_POST(self):
        POSTS["n"] += 1
        self._r()


IDENTITIES = {"identities": {
    "owner": {"headers": {"Authorization": "Bearer alice"}},
    "tester": {"headers": {"Authorization": "Bearer bob"}},
    "admin": {"headers": {"Authorization": "Bearer admin"}},
}}

FULL_SPEC = {"allow_state_change": False, "requests": [
    {"method": "GET", "path": "/api/orders/1", "expect": "owner_only"},
    {"method": "GET", "path": "/api/admin/users", "expect": "admin_only"},
]}

POST_SPEC = {"allow_state_change": False, "requests": [
    {"method": "POST", "path": "/api/orders/1", "expect": "owner_only"},
]}

WRITE_SPEC = {"allow_state_change": True, "requests": [
    {"method": "PATCH", "path": "/api/orders/1",
     "body": {"secret": "x"}, "expect": "owner_only"},
]}

SHARED_SPEC = {"allow_state_change": False, "requests": [
    {"method": "GET", "path": "/api/shared/config", "expect": "shared"},
]}


def run_case(name, mode, spec, check, want_posts=None):
    global MODE
    MODE = mode
    POSTS["n"] = 0
    captured.clear()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(IDENTITIES, fh)
        ipath = fh.name
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(spec, fh)
        apath = fh.name
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            A.run([f"http://127.0.0.1:{srv.server_address[1]}"],
                  identities=ipath, authz=apath)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    if want_posts is not None:
        ok = ok and POSTS["n"] == want_posts
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings, "
          f"{POSTS['n']} POSTs")
    return ok


def run_auto_case(name, mode, routes, check):
    global MODE
    MODE = mode
    captured.clear()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(IDENTITIES, fh)
        ipath = fh.name
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            A.run([f"http://127.0.0.1:{srv.server_address[1]}"],
                  identities=ipath, routes=routes, auto_authz=True)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_auto_case(
            "auto BOLA: tester reads owner object -> CRITICAL", "vulnerable",
            [{"method": "GET", "path": "/api/orders/1", "params": []}],
            lambda c: any(s == "CRITICAL" and "BOLA" in t for s, t, _ in c)),
        run_auto_case(
            "auto fixed: tester 403 -> 0", "fixed",
            [{"method": "GET", "path": "/api/orders/1", "params": []}],
            lambda c: len(c) == 0),
        run_auto_case(
            "auto unauth: anonymous gets owner JSON -> CRITICAL", "noauth",
            [{"method": "GET", "path": "/api/orders/1", "params": []}],
            lambda c: any(s == "CRITICAL" and "Unauthenticated" in t
                          for s, t, _ in c)),
        run_auto_case(
            "auto skips non-object/shared route -> 0", "vulnerable",
            [{"method": "GET", "path": "/api/shared/config", "params": []}],
            lambda c: len(c) == 0),
        run_case("fixed: owner 200, tester 403, anon 403 -> 0", "fixed",
                 FULL_SPEC, lambda c: len(c) == 0),
        run_case("shared: owner+tester same JSON -> 0", "fixed",
                 SHARED_SPEC, lambda c: len(c) == 0),
        run_case("BOLA: tester reads owner object -> CRITICAL", "vulnerable",
                 FULL_SPEC, lambda c: any(s == "CRITICAL" and "BOLA" in t
                                          for s, t, _ in c)),
        run_case("auth bypass: anonymous gets owner JSON -> CRITICAL", "noauth",
                 FULL_SPEC, lambda c: any(s == "CRITICAL" and "Unauthenticated" in t
                                          for s, t, _ in c)),
        run_case("BFLA: tester reaches admin-only -> CRITICAL", "admin_vuln",
                 FULL_SPEC, lambda c: any(s == "CRITICAL" and "Privilege" in t
                                          for s, t, _ in c)),
        run_case("state-change gate: POST skipped, zero POSTs", "fixed",
                 POST_SPEC, lambda c: len(c) == 0, want_posts=0),
        run_case("write-path fixed: tester PATCH 403 -> 0", "write_fixed",
                 WRITE_SPEC, lambda c: len(c) == 0),
        run_case("write-path BOLA: tester PATCH owner object -> CRITICAL",
                 "write_vuln", WRITE_SPEC,
                 lambda c: any(s == "CRITICAL" and "write" in t.lower()
                               for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
