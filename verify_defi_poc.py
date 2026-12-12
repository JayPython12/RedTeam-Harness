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


def _ok_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), OK)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _write_forge(d, body):
    forge = os.path.join(d, "forge")
    with open(forge, "w") as fh:
        fh.write(body)
    os.chmod(forge, 0o755)
    return forge


def project_mode_success():
    """DEFI_POC_PROJECT runs an existing project and parses its pass."""
    srv = _ok_server()
    old_path = os.environ.get("PATH", "")
    with tempfile.TemporaryDirectory() as d:
        proj = os.path.join(d, "proj")
        os.makedirs(proj)
        with open(os.path.join(proj, "foundry.toml"), "w") as fh:
            fh.write("[profile.default]\n")
        _write_forge(d, '#!/bin/sh\n'
                        'if [ "$1" = "test" ]; then echo "Suite result: ok"; fi\n'
                        'exit 0\n')
        os.environ["PATH"] = d + ":" + old_path
        os.environ["ALLOW_FOUNDRY"] = "1"
        os.environ["DEFI_POC_PROJECT"] = proj
        os.environ.pop("DEFI_POC_MATCH", None)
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
            os.environ.pop("DEFI_POC_PROJECT", None)
            srv.shutdown()
    return any(s == "CRITICAL" and "Foundry PoC succeeded" in t
               for s, t, _ in captured)


def no_match_is_info():
    """A missing test must be INFO, not a bogus MEDIUM PoC result."""
    srv = _ok_server()
    old_path = os.environ.get("PATH", "")
    with tempfile.TemporaryDirectory() as d:
        os.environ["ALLOW_FOUNDRY"] = "1"
        _write_forge(d, '#!/bin/sh\n'
                        'if [ "$1" = "test" ]; then\n'
                        '  echo "No tests match the provided pattern";\n'
                        'fi\nexit 0\n')
        os.environ["PATH"] = d + ":" + old_path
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
            os.environ.pop("DEFI_POC_PROJECT", None)
            srv.shutdown()
    return (len(captured) == 1 and captured[0][0] == "INFO"
            and "not found" in captured[0][1])


def template_uses_real_test_name():
    """Template scaffolding must match the upstream `testAttack`, not
    `testExploit` (which silently selects zero tests)."""
    srv = _ok_server()
    old_path = os.environ.get("PATH", "")
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "args.log")
        _write_forge(
            d,
            '#!/bin/sh\n'
            'echo "$@" >> "%s"\n'
            'if [ "$1" = "init" ]; then\n'
            '  mkdir -p "$2"; printf "[profile.default]\\n" > "$2/foundry.toml";\n'
            'fi\n'
            'if [ "$1" = "test" ]; then echo "Suite result: ok"; fi\n'
            'exit 0\n' % log)
        os.environ["PATH"] = d + ":" + old_path
        os.environ["ALLOW_FOUNDRY"] = "1"
        os.environ.pop("DEFI_POC_PROJECT", None)
        os.environ.pop("DEFI_POC_MATCH", None)
        P.FINDINGS.clear()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                P.run(["0xabc"],
                      rpc_url=f"http://127.0.0.1:{srv.server_address[1]}",
                      attack_types=("flash_loan",))
        finally:
            os.environ["PATH"] = old_path
            os.environ.pop("ALLOW_FOUNDRY", None)
            srv.shutdown()
        args = open(log).read() if os.path.exists(log) else ""
    return "testAttack" in args and "testExploit" not in args


def main():
    results = [
        case("no rpc_url -> skip, no findings", no_rpc),
        case("ALLOW_FOUNDRY unset -> refuses", gate_off),
        case("forge missing -> refuses", forge_missing),
        case("fake forge 'Suite result: ok' -> CRITICAL", fake_forge),
        case("DEFI_POC_PROJECT existing project -> CRITICAL", project_mode_success),
        case("no matching test -> INFO (not MEDIUM)", no_match_is_info),
        case("template match uses testAttack", template_uses_real_test_name),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
