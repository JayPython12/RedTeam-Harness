#!/usr/bin/env python3
"""Per-module reachability behavioural test.

For every generic module (the ones with the standard run(targets, **kw) shape),
run it in a subprocess twice:

  dead target (127.0.0.1:1)  -> must print "target unreachable"
  live target (local server) -> must NOT print "target unreachable"

Subprocess isolation means a slow or hung module cannot stall the suite; it is
reported as TIMEOUT rather than hanging the run.

Excluded by design (see CONTRIBUTING): recon, defi_poc (bespoke dispatch),
and defi_advanced (defaults to an external RPC endpoint).
"""
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = "."
DEAD = "http://127.0.0.1:1"
TIMEOUT = 60
# infra does external S3/DNS checks after the probe; give it room.
TIMEOUTS = {"infra": 90}

MODULES = [
    "api_advanced", "api_auth_bypass", "baas_anon", "business_logic",
    "cache_poison", "cloud_container", "cors", "credential_exposure", "defi",
    "deserialization", "desync", "fileupload", "framework_misconfig", "idor",
    "infra", "injection", "nextjs_rce", "oauth_sso", "protocol_attacks",
    "race_smuggling", "ssrf", "websocket_attacks",
]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _ok(self):
        body = b"<!doctype html><html><head><title>ok</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _ok
    do_HEAD = _ok


def run_once(module, target):
    code = (
        "import sys\n"
        "sys.path.insert(0, 'modules')\n"
        f"import {module} as m\n"
        f"m.run([{target!r}])\n"
    )
    try:
        p = subprocess.run([sys.executable, "-c", code],
                           capture_output=True, text=True,
                           timeout=TIMEOUTS.get(module, TIMEOUT), cwd=REPO)
        return p.returncode, (p.stdout or "") + (p.stderr or ""), False
    except subprocess.TimeoutExpired:
        return None, "", True


def check(module, port):
    dead_rc, dead_out, dead_to = run_once(module, DEAD)
    live_url = f"http://127.0.0.1:{port}"
    live_rc, live_out, live_to = run_once(module, live_url)

    problems = []
    if dead_to:
        problems.append("dead: TIMEOUT")
    elif dead_rc != 0:
        problems.append(f"dead: exit {dead_rc}")
    elif "target unreachable" not in dead_out:
        problems.append("dead: no SKIP")

    if live_to:
        problems.append("live: TIMEOUT")
    elif live_rc != 0:
        problems.append(f"live: exit {live_rc}")
    elif "target unreachable" in live_out:
        problems.append("live: wrongly skipped")

    ok = not problems
    print(f"[{'PASS' if ok else 'FAIL'}] {module:22} "
          f"{'ok' if ok else '; '.join(problems)}")
    if not ok:
        tail = (dead_out + live_out).strip().splitlines()[-3:]
        for line in tail:
            print(f"        | {line[:160]}")
    return ok


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    results = [check(m, port) for m in MODULES]
    srv.shutdown()
    passed = sum(results)
    print(f"\n{passed}/{len(results)} modules passed")
    print("RESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
