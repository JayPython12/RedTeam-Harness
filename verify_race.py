#!/usr/bin/env python3
"""Behavioural tests for modules/race_engine.py (double-spend TOCTOU)."""
import contextlib
import importlib
import io
import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.race_engine as R  # noqa: E402
import modules.race_smuggling as RS  # noqa: E402
importlib.reload(R)
importlib.reload(RS)

captured = []
R.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "fixed"
STATE = {"balance": 1, "posts": 0, "lock": threading.Lock()}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] == "/balance":
            return self._send(200, {"balance": STATE["balance"]})
        self._send(200, {"ok": True})

    do_HEAD = do_GET

    def do_POST(self):
        STATE["posts"] += 1
        if MODE == "fixed":
            with STATE["lock"]:
                self._redeem()
        else:
            self._redeem()

    def _redeem(self):
        if STATE["balance"] >= 1:
            time.sleep(0.15)          # widen the check-then-act window
            STATE["balance"] -= 1
            self._send(200, {"status": "success", "ok": True})
        else:
            self._send(409, {"status": "already_redeemed"})


def run_case(name, mode, spec, check, want_posts=None):
    global MODE
    MODE = mode
    STATE["balance"] = 1
    STATE["posts"] = 0
    captured.clear()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(spec, fh)
        path = fh.name
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            R.run([f"http://127.0.0.1:{srv.server_address[1]}"], race=path)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    if want_posts is not None:
        ok = ok and STATE["posts"] == want_posts
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings, "
          f"{STATE['posts']} POSTs")
    return ok


CFG = {"allow_state_change": True, "concurrency": 8, "requests": [
    {"method": "POST", "path": "/redeem", "expect_successes": 1}]}
RAW_CFG = {"allow_state_change": True, "concurrency": 8, "sync": "last-byte",
           "requests": [{"method": "POST", "path": "/redeem",
                         "expect_successes": 1}]}
GATED = {"allow_state_change": False, "concurrency": 8, "requests": [
    {"method": "POST", "path": "/redeem", "expect_successes": 1}]}
INV_CFG = {"allow_state_change": True, "concurrency": 2, "requests": [{
    "method": "POST", "path": "/redeem", "expect_successes": 1,
    "read": {"method": "GET", "path": "/balance"},
    "invariants": [{"op": "min", "path": "balance", "value": 0,
                    "severity": "HIGH"}]}]}


class FakeResponse:
    def __init__(self, status, body, ctype):
        self.status_code = status
        self.text = body
        self.headers = {"Content-Type": ctype}


def race_false_positive_checks():
    captured = []
    RS.finding = lambda *args: captured.append(args)
    html = [FakeResponse(200, "<html>login</html>", "text/html")
            for _ in range(15)]
    RS.analyze_race_responses(html, "http://x/register",
                              "concurrent-registration")
    html_ok = not captured
    json_ok = [FakeResponse(200, '{"status":"success","id":1}',
                            "application/json") for _ in range(15)]
    RS.analyze_race_responses(json_ok, "http://x/register",
                              "concurrent-registration",
                              success_filter=RS._registration_success)
    json_ok = bool(captured)
    return html_ok, json_ok


def main():
    html_ok, json_ok = race_false_positive_checks()
    results = [
        html_ok,
        json_ok,
        run_case("fixed: locked check-then-act -> one success", "fixed", CFG,
                 lambda c: len(c) == 0),
        run_case("vulnerable: unlocked check-then-act -> CRITICAL", "vuln", CFG,
                 lambda c: any(s == "CRITICAL" and "Race condition" in t
                               for s, t, _ in c)),
        run_case("gate: allow_state_change=false -> zero requests", "fixed",
                 GATED, lambda c: len(c) == 0, want_posts=0),
        run_case("fixed: last-byte sync -> one success", "fixed", RAW_CFG,
                 lambda c: len(c) == 0),
        run_case("vulnerable: last-byte sync -> CRITICAL", "vuln", RAW_CFG,
                 lambda c: any(s == "CRITICAL" and "Race condition" in t
                               for s, t, _ in c)),
        run_case("fixed: state invariant holds after race", "fixed", INV_CFG,
                 lambda c: len(c) == 0),
        run_case("vulnerable: state invariant violated after race", "vuln",
                 INV_CFG,
                 lambda c: any(s == "HIGH" and "Race invariant" in t
                               for s, t, _ in c)),
    ]
    print(f"[{'PASS' if html_ok else 'FAIL'}] HTML catch-all is not a race success")
    print(f"[{'PASS' if json_ok else 'FAIL'}] JSON registration success still fires")
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
