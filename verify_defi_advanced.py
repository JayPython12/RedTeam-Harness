#!/usr/bin/env python3
"""Behavioural tests for modules/defi_advanced.py (JS bundle detectors)."""
import contextlib
import importlib
import io
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.defi_advanced as DA  # noqa: E402
importlib.reload(DA)

captured = []
DA.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

PAGE = b'<html><script src="/app.js"></script></html>'
JS_DIRTY = (b'const net="ropsten";'
            b'const addr="0x1111111111111111111111111111111111111111";')
JS_CLEAN = b'const addr="0x1111111111111111111111111111111111111111";'
MODE = "clean"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _r(self):
        if self.path == "/":
            body, status, ctype = PAGE, 200, "text/html"
        elif self.path == "/app.js":
            body = JS_DIRTY if MODE == "dirty" else JS_CLEAN
            status, ctype = 200, "application/javascript"
        else:
            body, status, ctype = b"", 404, "text/plain"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = _r


def run_case(name, mode, check):
    global MODE
    MODE = mode
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        session = requests.Session()
        with contextlib.redirect_stdout(io.StringIO()):
            DA.scan_js_for_contracts(url, session)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


# ── ERC-1271 false-positive regression ──────────────────────────────────────
ADDR_PLAIN = "0x" + "11" * 20
ADDR_1271 = "0x" + "22" * 20
ADDR_1271_DOMAIN = "0x" + "33" * 20
CODE_PLAIN = "0x6080604052"  # no 0x1626ba7e selector
CODE_1271 = "0x6080604052" + "1626ba7e" + "00"


class RpcHandler(BaseHTTPRequestHandler):
    """Minimal JSON-RPC endpoint backing the ERC-1271 regression cases."""

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            req = {}
        method, params = req.get("method"), (req.get("params") or [])
        result = None
        if method == "eth_getCode":
            addr = str(params[0]).lower()
            result = CODE_1271 if addr in (ADDR_1271, ADDR_1271_DOMAIN) else CODE_PLAIN
        elif method == "eth_getStorageAt":
            result = "0x" + "00" * 32
        elif method == "eth_call":
            call = params[0] if params else {}
            data = call.get("data", "")
            to = str(call.get("to", "")).lower()
            if data.startswith("0x84b0196e"):
                # Absent entrypoint -> empty/revert; present -> encoded tuple.
                result = "0x" if to == ADDR_1271 else "0x" + "11" * 32
            else:
                result = "0x"
        body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1),
                           "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def erc1271_no_false_positive():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), RpcHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    session = requests.Session()

    def run(addr):
        captured.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            DA.test_erc1271_domain_separation(addr, url, session)
        return list(captured)

    try:
        plain = run(ADDR_PLAIN)
        missing = run(ADDR_1271)
        full = run(ADDR_1271_DOMAIN)
    finally:
        srv.shutdown()
    ok = (len(plain) == 0
          and any(s == "MEDIUM" for s, _, _ in missing)
          and any(s == "HIGH" for s, _, _ in full))
    print(f"[{'PASS' if ok else 'FAIL'}] ERC-1271 scope: plain={len(plain)} "
          f"missing-domain={len(missing)} full={len(full)}")
    return ok


def main():
    results = [
        run_case("benign: JS without deprecated testnet refs", "clean",
                 lambda c: len(c) == 0),
        run_case("deprecated testnet (ropsten) in JS -> MEDIUM", "dirty",
                 lambda c: any(s == "MEDIUM" and "Deprecated testnet" in t
                               for s, t, _ in c)),
        erc1271_no_false_positive(),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
