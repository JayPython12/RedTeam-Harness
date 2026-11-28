#!/usr/bin/env python3
"""Behavioural tests for modules/graphql_authz.py (BOLA/BFLA/auth bypass)."""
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
import modules.graphql_authz as G  # noqa: E402
importlib.reload(G)

captured = []
G.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "fixed"
POSTS = {"n": 0}
USER = {"user": {"id": "1", "email": "alice@example.com", "role": "admin"}}
ADMIN = {"adminUsers": [{"id": "1", "email": "alice@example.com"}]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        POSTS["n"] += 1
        n = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            body = {}
        auth = self.headers.get("Authorization", "")
        query = (body.get("query") or "").lower()

        if "adminusers" in query:
            if MODE == "fixed":
                ok = auth == "Bearer admin"
            elif MODE == "noauth":
                ok = True
            else:
                ok = bool(auth)
            payload = {"data": ADMIN} if ok else {"errors": [{"message": "forbidden"}]}
        elif "user" in query:
            if MODE == "fixed":
                ok = auth == "Bearer alice"
            elif MODE == "noauth":
                ok = True
            else:
                ok = bool(auth)
            payload = {"data": USER} if ok else {"errors": [{"message": "forbidden"}]}
        else:
            payload = {"data": {"ok": True}}

        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


IDENTITIES = {"identities": {
    "owner": {"headers": {"Authorization": "Bearer alice"}},
    "tester": {"headers": {"Authorization": "Bearer bob"}},
    "admin": {"headers": {"Authorization": "Bearer admin"}},
}}

CFG = {"endpoint": "/graphql", "allow_state_change": False, "introspect": False,
       "queries": [
           {"name": "user", "query": "query($id:ID!){user(id:$id){id email role}}",
            "variables": {"id": "1"}, "expect": "owner_only"},
           {"name": "adminUsers", "query": "{adminUsers{id email}}",
            "expect": "admin_only"}]}

MUT_CFG = {"endpoint": "/graphql", "allow_state_change": False,
           "queries": [{"name": "del", "query": "mutation{deleteUser(id:1)}",
                        "expect": "owner_only"}]}


def run_case(name, mode, cfg, check, want_posts=None):
    global MODE
    MODE = mode
    POSTS["n"] = 0
    captured.clear()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(IDENTITIES, fh)
        ipath = fh.name
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        gpath = fh.name
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            G.run([f"http://127.0.0.1:{srv.server_address[1]}"],
                  identities=ipath, graphql=gpath)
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


def main():
    results = [
        run_case("fixed: owner/admin only -> 0", "fixed", CFG,
                 lambda c: len(c) == 0),
        run_case("BOLA+BFLA: tester gets baseline data -> CRITICAL", "vuln", CFG,
                 lambda c: sum(1 for s, t, _ in c if s == "CRITICAL") >= 2),
        run_case("auth bypass: anonymous gets data -> CRITICAL", "noauth", CFG,
                 lambda c: any(s == "CRITICAL" and "unauthenticated" in t.lower()
                               for s, t, _ in c)),
        run_case("mutation gate: skipped without allow_state_change", "fixed",
                 MUT_CFG, lambda c: len(c) == 0, want_posts=0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
