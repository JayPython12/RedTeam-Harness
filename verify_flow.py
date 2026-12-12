#!/usr/bin/env python3
"""Behavioural tests for modules/flow_engine.py (stateful bypass)."""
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
import modules.flow_engine as F  # noqa: E402
importlib.reload(F)
import invariant  # noqa: E402

captured = []
F.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "fixed"
STATE = {"paid": set(), "posts": 0, "step3": 0,
         "coupon": {"n": 0, "total": 10}, "total_hit": 0}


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
        path = self.path.split("?")[0]
        if path == "/invariant":
            return self._send(200, {"coupons": ["A", "A"], "total": 30,
                                    "orders": [{"totalPrice": -1}]})
        if path == "/step2":
            return self._send(200, {"bad": True})
        if path == "/step3":
            STATE["step3"] += 1
            return self._send(200, {"ok": True})
        if path == "/coupon/apply":
            STATE["coupon"]["n"] += 1
            n = STATE["coupon"]["n"]
            if MODE == "coupon_rejected" and n > 1:
                return self._send(400, {"error": "coupon already applied"})
            if MODE == "coupon_doubled" and n > 1:
                STATE["coupon"]["total"] = 0
                return self._send(200, {"appliedCoupons": ["SAVE10", "SAVE10"],
                                        "total": 0})
            return self._send(200, {"appliedCoupons": ["SAVE10"],
                                    "total": STATE["coupon"]["total"]})
        if path == "/coupon/total":
            STATE["total_hit"] += 1
            return self._send(200, {"total": STATE["coupon"]["total"]})
        self._send(200, {"ok": True})

    do_HEAD = do_GET

    def do_POST(self):
        STATE["posts"] += 1
        n = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            body = {}
        path = self.path.split("?")[0]

        parts = [p for p in path.split("/") if p]
        cart_id = parts[1] if len(parts) > 1 else ""
        if path == "/cart":
            self._send(200, {"id": f"c{STATE['posts']}"})
        elif path.endswith("/pay"):
            amount = body.get("amount", 0)
            if MODE == "fixed" and not (isinstance(amount, (int, float)) and amount > 0):
                self._send(400, {"error": "invalid amount"})
            else:
                STATE["paid"].add(cart_id)
                self._send(200, {"status": "paid"})
        elif path.endswith("/fulfill"):
            if MODE == "fixed" and cart_id not in STATE["paid"]:
                self._send(403, {"error": "payment required"})
            else:
                self._send(200, {"status": "fulfilled"})
        else:
            self._send(404, {"error": "not found"})


CART = {"id": "cart", "method": "POST", "path": "/cart",
        "body": {"item": "x"}, "extract": {"cart": "id"}}
PAY = {"id": "pay", "method": "POST", "path": "/cart/{cart}/pay",
       "body": {"amount": 100}}
FULFILL = {"id": "fulfill", "method": "POST", "path": "/cart/{cart}/fulfill",
           "body": {}}

SKIP_CFG = {"allow_state_change": True, "flows": [{
    "name": "skip-payment", "steps": [CART, PAY, FULFILL],
    "skip": ["pay"], "expect": "reject_final"}]}

MUT_CFG = {"allow_state_change": True, "flows": [{
    "name": "negative-amount", "steps": [CART, PAY, FULFILL],
    "mutations": [{"label": "negative", "step": "pay",
                   "field": "amount", "value": -5}],
    "expect": "reject_final"}]}

GATED = {"allow_state_change": False, "flows": [{
    "name": "skip-payment", "steps": [CART, PAY, FULFILL],
    "skip": ["pay"], "expect": "reject_final"}]}

INV_CFG = {"allow_state_change": True, "flows": [{
    "name": "coupon-invariant", "expect": "allowed",
    "steps": [{"id": "coupons", "method": "GET", "path": "/invariant"}],
    "invariants": [
        {"op": "count_max", "path": "coupons", "value": 1},
        {"op": "max", "path": "total", "value": 20},
        {"op": "min", "path": "orders.0.totalPrice", "value": 0},
    ]}]}

STEP_STEPS = [
    {"id": "s1", "method": "GET", "path": "/step1"},
    {"id": "s2", "method": "GET", "path": "/step2",
     "invariants": [{"op": "equals", "path": "bad", "value": False}]},
    {"id": "s3", "method": "GET", "path": "/step3"},
]
STEP_CONTINUE = {"allow_state_change": True, "flows": [{
    "name": "step-invariant", "expect": "allowed",
    "on_violation": "continue", "steps": STEP_STEPS}]}
STEP_STOP = {"allow_state_change": True, "flows": [{
    "name": "step-invariant", "expect": "allowed",
    "steps": [
        STEP_STEPS[0],
        {**STEP_STEPS[1], "on_violation": "stop"},
        STEP_STEPS[2],
    ]}]}

COUPON_CFG = {"allow_state_change": True, "flows": [{
    "name": "coupon-stacking", "expect": "allowed",
    "steps": [
        {"id": "apply1", "method": "GET", "path": "/coupon/apply",
         "invariants": [{"op": "count_max", "path": "appliedCoupons",
                         "value": 1}]},
        {"id": "apply2", "method": "GET", "path": "/coupon/apply",
         "on_violation": "continue",
         "invariants": [{"op": "count_max", "path": "appliedCoupons",
                         "value": 1, "severity": "HIGH"}]},
        {"id": "total", "method": "GET", "path": "/coupon/total",
         "invariants": [{"op": "min", "path": "total", "value": 10,
                         "severity": "HIGH"}]},
    ]}]}


def run_case(name, mode, cfg, check, want_posts=None):
    global MODE
    MODE = mode
    STATE["paid"] = set()
    STATE["posts"] = 0
    STATE["step3"] = 0
    STATE["coupon"] = {"n": 0, "total": 10}
    STATE["total_hit"] = 0
    captured.clear()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        path = fh.name
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            F.run([f"http://127.0.0.1:{srv.server_address[1]}"], flow=path)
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


def main():
    results = [
        run_case("fixed: skipped payment rejected -> 0", "fixed", SKIP_CFG,
                 lambda c: len(c) == 0),
        run_case("vuln: skipped payment fulfilled -> CRITICAL", "vulnerable",
                 SKIP_CFG, lambda c: any(s == "CRITICAL" and "bypass" in t
                                          for s, t, _ in c)),
        run_case("fixed: negative amount rejected -> 0", "fixed", MUT_CFG,
                 lambda c: len(c) == 0),
        run_case("vuln: negative amount fulfilled -> CRITICAL", "vulnerable",
                 MUT_CFG, lambda c: any(s == "CRITICAL" and "bypass" in t
                                         for s, t, _ in c)),
        run_case("invariant violation -> HIGH", "fixed", INV_CFG,
                 lambda c: any(s == "HIGH" and "Invariant violated" in t
                               for s, t, _ in c)),
        run_case("per-step continue: finding + final step runs", "fixed",
                 STEP_CONTINUE,
                 lambda c: any("step s2" in t for _s, t, _u in c)
                 and STATE["step3"] == 1),
        run_case("per-step stop: finding, final step does not run", "fixed",
                 STEP_STOP,
                 lambda c: any("step s2" in t for _s, t, _u in c)
                 and STATE["step3"] == 0),
        run_case("coupon doubled: step + total findings", "coupon_doubled",
                 COUPON_CFG,
                 lambda c: len(c) >= 2
                 and any("apply2" in t for _s, t, _u in c)
                 and any("step total" in t for _s, t, _u in c)
                 and STATE["total_hit"] == 1),
        run_case("coupon rejected: no finding, total not read",
                 "coupon_rejected", COUPON_CFG,
                 lambda c: len(c) == 0 and STATE["total_hit"] == 0),
        run_case("coupon accepted once: no finding", "coupon_once",
                 COUPON_CFG,
                 lambda c: len(c) == 0 and STATE["total_hit"] == 1),
        run_case("gate: allow_state_change=false -> zero POSTs", "fixed", GATED,
                 lambda c: len(c) == 0, want_posts=0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
