#!/usr/bin/env python3
"""Behavioural test for modules/object_factory.py."""
import contextlib
import importlib
import io
import json
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.object_factory as M
importlib.reload(M)

MODE = "vuln"
ORDERS = {}
NEXT = [100]
REQUESTS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _auth(self):
        value = self.headers.get("Authorization", "")
        if value == "Bearer owner":
            return "owner"
        if value == "Bearer tester":
            return "tester"
        return "anonymous"

    def _order_id(self):
        return self.path.rstrip("/").rsplit("/", 1)[-1]

    def do_GET(self):
        REQUESTS.append(("GET", self.path, self._auth()))
        if self.path == "/":
            return self._json(404, {"error": "not found"})
        oid = self._order_id()
        if oid not in ORDERS:
            return self._json(404, {"error": "not found"})
        who = self._auth()
        if MODE == "fixed" and who == "tester":
            return self._json(403, {"error": "forbidden"})
        if MODE == "fixed" and who == "anonymous":
            return self._json(401, {"error": "unauthorized"})
        return self._json(200, ORDERS[oid])

    def do_POST(self):
        REQUESTS.append(("POST", self.path, self._auth()))
        if self._auth() != "owner":
            return self._json(403, {"error": "forbidden"})
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        oid = str(NEXT[0])
        NEXT[0] += 1
        ORDERS[oid] = {"id": int(oid), "sku": body.get("sku"),
                       "qty": body.get("qty", 1)}
        return self._json(201, ORDERS[oid])

    def do_PATCH(self):
        REQUESTS.append(("PATCH", self.path, self._auth()))
        oid = self._order_id()
        if oid not in ORDERS:
            return self._json(404, {"error": "not found"})
        if MODE == "fixed" and self._auth() == "tester":
            return self._json(403, {"error": "forbidden"})
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        ORDERS[oid].update(body)
        return self._json(200, ORDERS[oid])

    def do_DELETE(self):
        REQUESTS.append(("DELETE", self.path, self._auth()))
        oid = self._order_id()
        if oid not in ORDERS:
            return self._json(404, {"error": "not found"})
        if MODE == "fixed" and self._auth() == "tester":
            return self._json(403, {"error": "forbidden"})
        if MODE == "cleanup_fail":
            if self._auth() == "tester":
                return self._json(403, {"error": "forbidden"})
            return self._json(500, {"error": "cleanup unavailable"})
        del ORDERS[oid]
        return self._json(204, {})


def run_case(name, mode, confirm, check):
    global MODE
    MODE = mode
    ORDERS.clear()
    NEXT[0] = 100
    REQUESTS.clear()
    M.FINDINGS.clear()
    M._SEEN.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as d:
        ids = f"{d}/ids.json"
        cfg_path = f"{d}/objects.json"
        json.dump({"identities": {
            "owner": {"headers": {"Authorization": "Bearer owner"}},
            "tester": {"headers": {"Authorization": "Bearer tester"}}}},
            open(ids, "w"))
        json.dump({
            "confirm": confirm, "allow_state_change": confirm,
            "owner": "owner", "tester": "tester", "anonymous": True,
            "create": {"method": "POST", "path": "/api/orders",
                       "json": {"sku": "TEST", "qty": 1}, "id_path": "id"},
            "read": {"method": "GET", "path": "/api/orders/{id}"},
            "update": {"method": "PATCH", "path": "/api/orders/{id}",
                       "json": {"qty": 2}},
            "delete": {"method": "DELETE", "path": "/api/orders/{id}"},
        }, open(cfg_path, "w"))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = M.run([base], objects=cfg_path, identities=ids)
        finally:
            srv.shutdown()
    ok = check(findings)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(findings)} findings")
    return ok


def run_cli():
    """Real CLI dispatch: --objects must load the module and write a report."""
    global MODE
    MODE = "vuln"
    ORDERS.clear()
    NEXT[0] = 100
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as d:
        ids = f"{d}/ids.json"
        cfg_path = f"{d}/objects.json"
        scope = f"{d}/scope.yaml"
        out = f"{d}/out"
        json.dump({"identities": {
            "owner": {"headers": {"Authorization": "Bearer owner"}},
            "tester": {"headers": {"Authorization": "Bearer tester"}}}},
            open(ids, "w"))
        json.dump({
            "confirm": True, "allow_state_change": True,
            "owner": "owner", "tester": "tester", "anonymous": True,
            "create": {"method": "POST", "path": "/api/orders",
                       "json": {"sku": "TEST", "qty": 1}, "id_path": "id"},
            "read": {"method": "GET", "path": "/api/orders/{id}"},
        }, open(cfg_path, "w"))
        open(scope, "w").write('engagement: cli\nin_scope: ["127.0.0.1"]\n')
        proc = subprocess.run(
            [sys.executable, "harness.py", "-t", base, "--scope", scope,
             "--identities", ids, "--objects", cfg_path, "--modules", "objects",
             "--max-rps", "20", "--module-timeout", "60", "-o", out],
            capture_output=True, text=True, timeout=180, cwd=".")
        reports = f"{out}/reports"
        data = []
        import glob
        for path in glob.glob(f"{reports}/findings_*.json"):
            data.extend(json.load(open(path)))
        ok = (proc.returncode == 0
              and any(f.get("module") == "objects" for f in data)
              and any(f.get("severity") == "CRITICAL" for f in data))
        if not ok:
            print((proc.stdout or "")[-800:])
            print((proc.stderr or "")[-400:])
    srv.shutdown()
    print(f"[{'PASS' if ok else 'FAIL'}] CLI dispatch --objects")
    return ok


def run_signer():
    """Ticko action signer attaches a signature and target without network."""
    from eth_account import Account
    from signers.ticko_action import sign
    test_key = "0x" + "11" * 32
    address = Account.from_key(test_key).address
    cfg = {"type": "signers.ticko_action:sign", "private_key": test_key,
           "chain_id": 84257, "profile": "ticko",
           "action_tag": "CancelOrder", "action_fields": ["order_id"],
           "target_address": address}
    req = sign(cfg, {"address": address}, {"json": {"order_id": "42"}})
    body = req["json"]
    ok = (body.get("signer_address") == address
          and body.get("target_address") == address
          and body.get("order_id") == "42"
          and isinstance(body.get("signature"), dict)
          and body["signature"].get("r"))
    print(f"[{'PASS' if ok else 'FAIL'}] ticko action signer")
    return ok


def main():
    results = [
        run_case("vulnerable: read/write/delete as tester", "vuln", True,
                 lambda f: (
                     any(x["severity"] == "CRITICAL" and "BOLA" in x["title"]
                         for x in f)
                     and any("BOLA-write" in x["title"] for x in f)
                     and any("BOLA-delete" in x["title"] for x in f))),
        run_case("fixed: tester 403, anonymous 401", "fixed", True,
                 lambda f: not any(x["severity"] in ("CRITICAL", "HIGH")
                                   for x in f)),
        run_case("cleanup failure surfaced, not swallowed", "cleanup_fail",
                 True, lambda f: any("cleanup failed" in x["title"].lower()
                                     and x["severity"] == "INFO" for x in f)),
        run_case("gate off: refused with zero requests", "vuln", False,
                 lambda f: len(f) == 0 and not REQUESTS),
        run_cli(),
        run_signer(),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
