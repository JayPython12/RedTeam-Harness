#!/usr/bin/env python3
"""Behavioural tests for scope.py: matching, guard, rate limit, window, load."""
import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import scope as S  # noqa: E402
import requests  # noqa: E402

COUNT = {"n": 0}
LAST = {"headers": {}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        COUNT["n"] += 1
        LAST["headers"] = dict(self.headers)
        self.send_response(200)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def case(name, fn):
    ok = fn()
    print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    return ok


def matching():
    sc = S.Scope(in_scope=["*.example.test"],
                 exclude=["*.third.example.test"])
    checks = [
        sc.permits_host("a.example.test") is True,
        sc.permits_host("example.test") is True,
        sc.permits_host("evil.test") is False,
        sc.permits_host("a.third.example.test") is False,
        sc.permits_host("") is False,
        S.Scope(in_scope=["api.example.test"]).permits_host("x.api.example.test") is False,
    ]
    return all(checks)


def precise_matching():
    sc = S.Scope(in_scope=[
        "https://api.example.test/v2/*",
        "example.test:8443",
        "10.10.0.0/16",
        "*.wild.example.test",
    ], exclude=["https://api.example.test/v2/admin/*"])
    checks = [
        sc.permits_url("https://api.example.test/v2/users") is True,
        sc.permits_url("http://api.example.test/v2/users") is False,
        sc.permits_url("https://api.example.test/v3/users") is False,
        sc.permits_url("https://api.example.test/v2/admin/delete") is False,
        sc.permits_url("http://example.test:8443/x") is True,
        sc.permits_url("http://example.test:9999/x") is False,
        sc.permits_url("http://10.10.5.4/x") is True,
        sc.permits_url("http://10.11.5.4/x") is False,
        sc.permits_host("api.example.test") is True,
    ]
    allowed, reason = sc.explain("https://api.example.test/v3/users")
    checks += [allowed is False, "no in-scope rule" in reason]
    return all(checks)


def window():
    past = S.Scope(window="2000-01-01T00:00:00Z/2000-01-02T00:00:00Z")
    future = S.Scope(window="2999-01-01T00:00:00Z/2999-01-02T00:00:00Z")
    active = S.Scope(window="2000-01-01T00:00:00Z/2999-01-02T00:00:00Z")
    bad = False
    try:
        S.Scope(window="not-a-window")
    except ValueError:
        bad = True
    return (past.in_window() is False and future.in_window() is False
            and active.in_window() is True and bad)


def rate_limit():
    rl = S.RateLimiter(20)          # 50ms spacing
    t0 = time.monotonic()
    for _ in range(5):
        rl.wait()
    elapsed = time.monotonic() - t0
    return 0.15 <= elapsed <= 1.0


def guard(server):
    port = server.server_address[1]

    # blocked: host not in scope, no packet should reach the server
    S.BLOCKED.clear()
    COUNT["n"] = 0
    S.install_guard(S.Scope(in_scope=["allowed.test"]))
    blocked = False
    try:
        requests.get(f"http://127.0.0.1:{port}/", timeout=2)
    except S.ScopeViolation:
        blocked = True
    no_hit = COUNT["n"] == 0
    recorded = len(S.BLOCKED) == 1

    # permitted: host in scope, request goes through
    S.install_guard(S.Scope(in_scope=["127.0.0.1"]))
    r = requests.get(f"http://127.0.0.1:{port}/", timeout=2)
    allowed = r.status_code == 200 and COUNT["n"] == 1
    return blocked and no_hit and recorded and allowed


def scope_headers(server):
    port = server.server_address[1]
    sc = S.Scope(in_scope=["127.0.0.1"],
                 headers={"X-Bugcrowd-Username": "tester@bugcrowdninja.com"})
    S.install_guard(sc, None)
    requests.get(f"http://127.0.0.1:{port}/", timeout=2)
    got = LAST["headers"].get("X-Bugcrowd-Username")
    return got == "tester@bugcrowdninja.com"


def load():
    yaml_text = ("engagement: t\nin_scope:\n  - '*.example.test'\n"
                 "exclude:\n  - '*.bad.example.test'\n"
                 "headers:\n  X-Test: '1'\nmax_rps: 4.5\n"
                 "assessment:\n  type: client\n  client: Acme\n"
                 "  authorization: SOW-1\n")
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
        fh.write(yaml_text)
        ypath = fh.name
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump({"engagement": "t", "in_scope": ["*.example.test"]}, fh)
        jpath = fh.name
    a = S.Scope.load(ypath)
    b = S.Scope.load(jpath)
    return (a.permits_host("x.example.test") and not a.permits_host("x.bad.example.test")
            and b.permits_host("x.example.test") and a.engagement == "t"
            and a.headers.get("X-Test") == "1" and a.max_rps == 4.5
            and a.assessment.get("client") == "Acme")


def burst():
    S.install_guard(S.Scope(in_scope=["example.test"]), S.RateLimiter(2))
    with S.burst_mode():
        inside = S._STATE["limiter"] is None
    after = isinstance(S._STATE["limiter"], S.RateLimiter)
    return inside and after


def report_header():
    import harness
    from pathlib import Path
    sc = S.Scope(engagement="eng-1", in_scope=["*.example.test"],
                 exclude=["*.bad.example.test"],
                 assessment={"type": "client", "client": "Acme",
                             "authorization": "SOW-1"})
    finding = {"severity": "LOW", "title": "t", "module": "m",
               "url": "https://a.example.test", "detail": "d"}
    with tempfile.TemporaryDirectory() as d:
        md, _js = harness.generate_report([finding], d,
                                          ["https://a.example.test"], scope=sc)
        text = Path(md).read_text()
    return ("**Engagement:** eng-1" in text
            and "**In scope:** *.example.test" in text
            and "**Excluded:** *.bad.example.test" in text
            and "**Authorization:** SOW-1" in text)


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        results = [
            case("wildcard / exclude / empty host matching", matching),
            case("scheme/port/path/CIDR rules + explain", precise_matching),
            case("window: past/future refused, active allowed, bad raises", window),
            case("rate limiter spaces 5 calls at 20 rps", rate_limit),
            case("guard blocks out-of-scope with zero packets", lambda: guard(srv)),
            case("load from YAML and JSON", load),
            case("scope headers are attached to in-scope requests",
                 lambda: scope_headers(srv)),
            case("burst_mode disables only the limiter", burst),
            case("report header carries engagement + scope", report_header),
        ]
    finally:
        S.uninstall_guard()
        srv.shutdown()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
