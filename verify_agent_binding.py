#!/usr/bin/env python3
"""Behavioural test for modules/agent_binding.py.

Mock server with two policies:
  vulnerable - accepts every action (no signer<->target binding)
  fixed      - accepts only if signer_address is authorized for target_address

Asserts:
  1. vulnerable + cross-account action  -> CRITICAL finding
  2. vulnerable + replay                 -> HIGH finding
  3. fixed + unauthorized signer         -> no findings
  4. foreign target (not owned)          -> refused, zero POSTs
  5. allow_state_change != true          -> refused, zero POSTs
"""
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import modules.agent_binding as AB  # noqa: E402

STATE = {"mode": "vulnerable", "posts": 0, "heads": 0, "authorized": {}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_HEAD(self):
        STATE["heads"] += 1
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        STATE["posts"] += 1
        n = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            body = {}
        if STATE["mode"] == "vulnerable":
            ok = True
        else:
            tgt = str(body.get("target_address", "")).lower()
            sig = str(body.get("signer_address", "")).lower()
            ok = sig in STATE["authorized"].get(tgt, set())
        resp = ({"code": "0", "msg": "", "data": {}} if ok
                else {"code": "10016", "msg": "not authorized", "data": None})
        data = json.dumps(resp).encode()
        self.send_response(200 if ok else 403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


A = "0x" + "a" * 40
B = "0x" + "b" * 40
AGENT = "0x" + "1" * 40
FOREIGN = "0x" + "c" * 40


def body_for(target):
    return {
        "signer_address": AGENT,
        "target_address": target,
        "symbol_id": 20001,
        "client_order_id": "verify-1",
        "is_buy": True,
        "order_type": "limit",
        "quantity": "0.001",
        "price": "1",
        "nonce": 1,
        "expires_after": 9999999999999,
        "signature": {"r": "0x0", "s": "0x0", "v": 27},
    }


def make_cfg(port, owned, target, allow=True, replay=False):
    return {
        "endpoint": f"http://127.0.0.1:{port}/v1/trade/orders",
        "method": "POST",
        "allow_state_change": allow,
        "owned_addresses": owned,
        "success_http": [200, 201, 202],
        "success_codes": ["0"],
        "actions": [{
            "label": "cross-account",
            "expect": "reject",
            "replay": replay,
            "body": body_for(target),
        }],
    }


def run_case(name, port, cfg, want_findings, want_posts=None):
    AB.FINDINGS.clear()
    STATE["posts"] = 0
    STATE["heads"] = 0
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        path = fh.name
    AB.run([f"http://127.0.0.1:{port}"], agent_payload=path)
    n = len(AB.FINDINGS)
    ok = n == want_findings
    if want_posts is not None:
        ok = ok and STATE["posts"] == want_posts
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: findings={n} "
          f"(want {want_findings}) posts={STATE['posts']} "
          f"(want {want_posts if want_posts is not None else 'any'})")
    return ok


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    results = []

    STATE["mode"] = "vulnerable"
    results.append(run_case(
        "vulnerable: cross-account accepted -> CRITICAL + replay HIGH",
        port, make_cfg(port, [A, B], B, replay=True), want_findings=2,
        want_posts=2))

    STATE["mode"] = "fixed"
    STATE["authorized"] = {B: {B}}  # AGENT not authorized for B
    results.append(run_case(
        "fixed: unauthorized signer rejected -> no findings",
        port, make_cfg(port, [A, B], B), want_findings=0, want_posts=1))

    STATE["mode"] = "vulnerable"
    results.append(run_case(
        "guard: foreign target refused, zero POSTs",
        port, make_cfg(port, [A, B], FOREIGN), want_findings=0, want_posts=0))

    results.append(run_case(
        "guard: allow_state_change=false refused, zero POSTs",
        port, make_cfg(port, [A, B], B, allow=False), want_findings=0,
        want_posts=0))

    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
