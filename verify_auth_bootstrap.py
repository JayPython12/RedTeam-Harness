#!/usr/bin/env python3
"""Behavioural test for auth_bootstrap.py."""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            body = {}
        pw = body.get("password")
        token = {"owner-pass": "owner-tok", "tester-pass": "tester-tok"}.get(pw)
        if token:
            data = json.dumps({"access_token": token}).encode()
            self.send_response(200)
        else:
            data = b'{"error":"bad credentials"}'
            self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def run(args, env):
    return subprocess.run([sys.executable, os.path.join(HERE, "auth_bootstrap.py")] + args,
                          capture_output=True, text=True, env=env, timeout=60)


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    cfg = {"base_url": base, "identities": {
        "owner": {"login": {"method": "POST", "path": "/login",
                            "json": {"email": "o", "password": {"env": "OWNER_PASS"}}},
                  "extract": {"token": "access_token"}},
        "tester": {"login": {"method": "POST", "path": "/login",
                             "json": {"email": "t", "password": {"env": "TESTER_PASS"}}},
                   "extract": {"token": "access_token"}},
    }}

    with tempfile.TemporaryDirectory() as d:
        cpath = os.path.join(d, "auth.json")
        opath = os.path.join(d, "identities.json")
        with open(cpath, "w") as fh:
            json.dump(cfg, fh)

        env = {**os.environ, "OWNER_PASS": "owner-pass", "TESTER_PASS": "tester-pass"}
        p = run(["-c", cpath, "-o", opath], env)
        good = (p.returncode == 0 and os.path.exists(opath))
        out = json.load(open(opath)) if good else {}
        ok_headers = (out.get("identities", {}).get("owner", {}).get("headers", {})
                      .get("Authorization") == "Bearer owner-tok")
        no_secret = "owner-pass" not in open(opath).read() if good else False
        mode_ok = (os.stat(opath).st_mode & 0o777) == 0o600 if good else False
        print(f"[{'PASS' if good and ok_headers and no_secret and mode_ok else 'FAIL'}] "
              f"success: tokens emitted, password absent, mode 0600")

        env_bad = {**os.environ, "OWNER_PASS": "wrong", "TESTER_PASS": "wrong"}
        p2 = run(["-c", cpath, "-o", opath + ".bad"], env_bad)
        bad_ok = p2.returncode == 2 and not os.path.exists(opath + ".bad")
        print(f"[{'PASS' if bad_ok else 'FAIL'}] bad credentials: exit 2, no output")

    srv.shutdown()
    ok = good and ok_headers and no_secret and mode_ok and bad_ok
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
