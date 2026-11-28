#!/usr/bin/env python3
"""Behavioural tests for modules/defi_poc.py (gates + result parsing).

The last case injects a fake `forge` to exercise the module's decision logic
(exit code + 'Suite result: ok' -> CRITICAL). It tests the wrapper contract,
not Foundry itself.
"""
import contextlib
import importlib
import io
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.defi_poc as P  # noqa: E402
importlib.reload(P)

captured = []
P.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))


class OK(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _r(self):
        self.send_response(200)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_HEAD = do_POST = _r


def case(name, fn):
    ok = fn()
    print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    return ok


def no_rpc():
    P.FINDINGS.clear()
    with contextlib.redirect_stdout(io.StringIO()):
        res = P.run(["0xabc"], rpc_url=None)
    return res == []


def gate_off():
    P.FINDINGS.clear()
    os.environ.pop("ALLOW_FOUNDRY", None)
    try:
        P.run_foundry_poc("flash_loan", rpc_url="http://127.0.0.1:1")
        return False
    except RuntimeError as e:
        return "ALLOW_FOUNDRY" in str(e)


def forge_missing():
    old = os.environ.get("PATH", "")
    with tempfile.TemporaryDirectory() as d:
        os.environ["ALLOW_FOUNDRY"] = "1"
        os.environ["PATH"] = d
        try:
            P.run_foundry_poc("flash_loan", rpc_url="http://x")
            return False
        except RuntimeError as e:
            return "forge" in str(e).lower()
        finally:
            os.environ["PATH"] = old
            os.environ.pop("ALLOW_FOUNDRY", None)


def fake_forge():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), OK)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    old_path = os.environ.get("PATH", "")
    with tempfile.TemporaryDirectory() as d:
        forge = os.path.join(d, "forge")
        with open(forge, "w") as fh:
            fh.write('#!/bin/sh\n'
                     'if [ "$1" = "test" ]; then echo "Suite result: ok"; fi\n'
                     'exit 0\n')
        os.chmod(forge, 0o755)
        os.environ["PATH"] = d + ":" + old_path
        os.environ["ALLOW_FOUNDRY"] = "1"
        P.FINDINGS.clear()
        captured.clear()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                P.run(["0xabc"],
                      rpc_url=f"http://127.0.0.1:{srv.server_address[1]}",
                      attack_types=("flash_loan",))
        finally:
            os.environ["PATH"] = old_path
            os.environ.pop("ALLOW_FOUNDRY", None)
            srv.shutdown()
    return any(s == "CRITICAL" and "Foundry PoC succeeded" in t
               for s, t, _ in captured)


def main():
    results = [
        case("no rpc_url -> skip, no findings", no_rpc),
        case("ALLOW_FOUNDRY unset -> refuses", gate_off),
        case("forge missing -> refuses", forge_missing),
        case("fake forge 'Suite result: ok' -> CRITICAL", fake_forge),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
