#!/usr/bin/env python3
"""Behavioural tests for modules/offchain_authz.py.

Covers four lessons from authorized Web3 frontend/API reviews:
  1. client-supplied digest binding / signed replay;
  2. unauthenticated control/fork endpoints (+ state-change gate);
  3. public JS RPC key exposure + anonymous/spoofed-Origin read-only check;
  4. REST object query-param BOLA and WebSocket handshake auth parity.
"""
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
import modules.offchain_authz as O  # noqa: E402
importlib.reload(O)

CAP = []
O.finding = lambda sev, title, url, detail="", evidence="", confidence="confirmed": \
    CAP.append({"severity": sev, "title": title, "url": url,
                "detail": detail, "evidence": evidence,
                "confidence": confidence})

STATE = {
    "mode": "vulnerable",
    "signed_posts": 0,
    "control_posts": 0,
    "seen_nonces": set(),
    "stored": None,
    "value": 1,
    "rpc_mode": "anonymous",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, status, obj):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", ""):
            body = b'<html><script src="/app.js"></script></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/app.js":
            body = b'console.log("app")'
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/actions":
            self._json(200, STATE["stored"] or {})
            return
        if path == "/api/control/state":
            self._json(200, {"value": STATE["value"]})
            return
        if path == "/v1/records":
            auth = self.headers.get("Authorization", "")
            if STATE["mode"] == "fixed" and auth != "Bearer owner":
                self._json(401, {"error": "auth required"})
                return
            if STATE["mode"] == "empty":
                self._json(200, {"records": []})
                return
            self._json(200, {"records": [{"id": 1, "owner": "alice"}]})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        if path == "/api/signed-action":
            STATE["signed_posts"] += 1
            if STATE["mode"] == "vulnerable":
                STATE["stored"] = body
                self._json(200, {"ok": True})
                return
            # Fixed: recompute digest from payload and consume nonce.
            payload = body.get("payload", {})
            expected = __import__("hashlib").sha256(
                json.dumps(payload, sort_keys=True).encode()).hexdigest()
            nonce = body.get("nonce")
            if body.get("digest") != expected or nonce in STATE["seen_nonces"]:
                self._json(400, {"error": "digest mismatch or replay"})
                return
            STATE["seen_nonces"].add(nonce)
            STATE["stored"] = body
            self._json(200, {"ok": True})
            return
        if path == "/api/control":
            STATE["control_posts"] += 1
            if STATE["mode"] == "fixed":
                self._json(403, {"error": "admin auth required"})
                return
            STATE["value"] = body.get("value", STATE["value"])
            self._json(200, {"ok": True})
            return
        if path.startswith("/v2/"):
            origin = self.headers.get("Origin")
            if STATE["rpc_mode"] == "anonymous":
                self._json(200, {"jsonrpc": "2.0", "id": 1, "result": "0x1"})
            elif STATE["rpc_mode"] == "origin_only" and origin == "https://app.example":
                self._json(200, {"jsonrpc": "2.0", "id": 1, "result": "0x1"})
            else:
                self._json(401, {"error": "unauthorized"})
            return
        self._json(404, {"error": "not found"})


def _server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _reset(mode="vulnerable"):
    STATE.update({"mode": mode, "signed_posts": 0, "control_posts": 0,
                  "seen_nonces": set(), "stored": None, "value": 1})
    CAP.clear()


def _write(obj):
    fh = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, fh)
    fh.close()
    return fh.name


def _run_with_cfg(base, cfg):
    path = _write(cfg)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            O.run([base], offchain=path)
    finally:
        __import__("os").unlink(path)


def main():
    results = []

    def check(name, ok, detail=""):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    srv, base = _server()
    try:
        # 1. Signed digest binding: vulnerable accepts replay + mutated payload.
        _reset("vulnerable")
        baseline = {
            "nonce": 7,
            "payload": {"to": "0x1111111111111111111111111111111111111111",
                        "amount": 1},
            "digest": __import__("hashlib").sha256(
                json.dumps({"to": "0x1111111111111111111111111111111111111111",
                            "amount": 1}, sort_keys=True).encode()).hexdigest(),
            "signature": "0x" + "ab" * 65,
        }
        cfg = {"confirm": True, "allow_state_change": True,
               "signed_binding": {
                   "endpoint": "/api/signed-action", "method": "POST",
                   "baseline_body": baseline, "digest_field": "digest",
                   "payload_field": "payload",
                   "payload_mutations": [{"to": "0x" + "de" * 20}],
                   "replay": True, "verify_path": "/api/actions"}}
        _run_with_cfg(base, cfg)
        titles = [c["title"] for c in CAP]
        check("signed replay accepted -> HIGH",
              any("replay" in t.lower() for t in titles), titles)
        mut = [c for c in CAP if "Client-supplied digest" in c["title"]]
        check("mutated payload under client digest -> HIGH confirmed",
              bool(mut) and mut[0]["severity"] == "HIGH"
              and mut[0]["confidence"] == "confirmed", mut[:1])

        # Gate blocks without allow_state_change (zero POSTs).
        _reset("vulnerable")
        cfg_no_gate = json.loads(json.dumps(cfg))
        cfg_no_gate["allow_state_change"] = False
        _run_with_cfg(base, cfg_no_gate)
        check("signed_binding refuses without allow_state_change",
              len(CAP) == 0 and STATE["signed_posts"] == 0,
              f"posts={STATE['signed_posts']}")

        # Fixed recomputes digest & consumes nonce -> no findings.
        _reset("fixed")
        _run_with_cfg(base, cfg)
        check("signed_binding fixed digest/nonce -> 0",
              len(CAP) == 0, [c["title"] for c in CAP])

        # 2. Unauth control endpoint accepted + read-back confirmed.
        _reset("vulnerable")
        cfg_control = {"confirm": True, "allow_state_change": True,
                       "control_endpoints": [{
                           "method": "POST", "path": "/api/control",
                           "body": {"value": 0}, "success_status": [200],
                           "verify_path": "/api/control/state",
                           "verify_regex": '"value"\\s*:\\s*0'}]}
        _run_with_cfg(base, cfg_control)
        ctl = [c for c in CAP if "control endpoint" in c["title"]]
        check("unauth control endpoint -> HIGH confirmed",
              bool(ctl) and ctl[0]["confidence"] == "confirmed"
              and STATE["value"] == 0, ctl[:1])

        _reset("fixed")
        _run_with_cfg(base, cfg_control)
        check("control endpoint fixed 403 -> 0", len(CAP) == 0,
              [c["title"] for c in CAP])

        _reset("vulnerable")
        cfg_control_no_gate = json.loads(json.dumps(cfg_control))
        cfg_control_no_gate["allow_state_change"] = False
        _run_with_cfg(base, cfg_control_no_gate)
        check("control endpoint gate -> zero POSTs",
              len(CAP) == 0 and STATE["control_posts"] == 0,
              f"posts={STATE['control_posts']}")

        # 3. RPC key exposure: passive masked candidate, no raw key leaked.
        _reset("vulnerable")
        fake_key = "FAKEKEYFAKEKEY1234567890abcd"
        orig_find = O._find_rpc_keys
        orig_probe = O._probe_rpc_json
        try:
            O._find_rpc_keys = lambda text: [{
                "provider": "Alchemy",
                "url": f"{base}/v2/{fake_key}",
                "key": fake_key, "host": "127.0.0.1"}]
            cfg_rpc = {"rpc_exposure": {"scan": True, "validate": False}}
            _run_with_cfg(base, cfg_rpc)
            blob = json.dumps(CAP)
            check("passive RPC key -> MEDIUM candidate, raw key masked",
                  any(c["severity"] == "MEDIUM" and
                      "RPC provider key exposed" in c["title"] for c in CAP)
                  and fake_key not in blob, [c["title"] for c in CAP])

            # Anonymous validation succeeds.
            STATE["rpc_mode"] = "anonymous"
            CAP.clear()
            orig_harvest = O._harvest_bundles
            O._harvest_bundles = lambda *a, **k: "dummy"
            try:
                cfg_rpc["rpc_exposure"]["validate"] = True
                _run_with_cfg(base, cfg_rpc)
            finally:
                O._harvest_bundles = orig_harvest
            blob = json.dumps(CAP)
            check("RPC anonymous validation -> HIGH confirmed masked",
                  any(c["severity"] == "HIGH" and
                      "accepted anonymously" in c["title"] for c in CAP)
                  and fake_key not in blob, [c["title"] for c in CAP])

            # Spoofed Origin accepted only when no-Origin rejected.
            STATE["rpc_mode"] = "origin_only"
            CAP.clear()
            orig_harvest = O._harvest_bundles
            O._harvest_bundles = lambda *a, **k: "dummy"
            try:
                cfg_rpc["rpc_exposure"]["spoof_origin"] = "https://app.example"
                _run_with_cfg(base, cfg_rpc)
            finally:
                O._harvest_bundles = orig_harvest
            check("RPC spoofed Origin validation -> HIGH confirmed",
                  any(c["severity"] == "HIGH" and
                      "spoofed Origin" in c["title"] for c in CAP),
                  [c["title"] for c in CAP])

            STATE["rpc_mode"] = "reject"
            CAP.clear()
            orig_harvest = O._harvest_bundles
            O._harvest_bundles = lambda *a, **k: "dummy"
            try:
                _run_with_cfg(base, cfg_rpc)
            finally:
                O._harvest_bundles = orig_harvest
            check("RPC rejected validation -> MEDIUM candidate only",
                  any(c["severity"] == "MEDIUM" for c in CAP) and
                  not any(c["severity"] == "HIGH" for c in CAP),
                  [c["title"] for c in CAP])
        finally:
            O._find_rpc_keys = orig_find
            O._probe_rpc_json = orig_probe

        # 4. REST object query-param BOLA owner-vs-anon.
        _reset("vulnerable")
        cfg_rest = {"surface_parity": {
            "owner_headers": {"Authorization": "Bearer owner"},
            "rest": [{"path": "/v1/records", "param": "user_address",
                      "value": "0xabc"}]}}
        _run_with_cfg(base, cfg_rest)
        check("REST query-param BOLA -> CRITICAL confirmed",
              any(c["severity"] == "CRITICAL" and "query-parameter" in c["title"]
                  for c in CAP), [c["title"] for c in CAP])

        _reset("fixed")
        _run_with_cfg(base, cfg_rest)
        check("REST fixed 401 anon -> 0", len(CAP) == 0,
              [c["title"] for c in CAP])

        _reset("empty")
        _run_with_cfg(base, cfg_rest)
        check("REST empty-list anon -> 0", len(CAP) == 0,
              [c["title"] for c in CAP])

        # 5. WS anonymous handshake accepted while REST requires Bearer.
        _reset("vulnerable")

        class FakeSock:
            def __init__(self):
                self.closed = False
            def close(self):
                self.closed = True

        orig_hs, orig_recv = O.raw_ws_handshake, O.recv_ws_frame
        try:
            def hs_ok(host, port, path, headers=None, use_ssl=False, timeout=10):
                return FakeSock(), {"upgrade": "websocket"}
            O.raw_ws_handshake = hs_ok
            O.recv_ws_frame = lambda sock, timeout=2: b'{"secret":"x"}'
            CAP.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                O.run([base], offchain=_write({
                    "surface_parity": {
                        "ws": ["wss://api.example/v1/records/ws"],
                        "rest_requires_auth": True}}))
            check("WS unauth channel -> HIGH confirmed + frame",
                  any(c["severity"] == "HIGH" and
                      "WebSocket channel" in c["title"] and
                      c["confidence"] == "confirmed" for c in CAP),
                  [c["title"] for c in CAP])

            O.raw_ws_handshake = lambda *a, **k: (None,
                                                  "HTTP/1.1 403 Forbidden")
            CAP.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                O.run([base], offchain=_write({
                    "surface_parity": {"ws": ["wss://api.example/ws"]}}))
            check("WS fixed 403 -> 0", len(CAP) == 0,
                  [c["title"] for c in CAP])
        finally:
            O.raw_ws_handshake, O.recv_ws_frame = orig_hs, orig_recv

        # 6. Risk escalation when config supplied.
        import risk
        from types import SimpleNamespace
        check("risk escalates offchain with config",
              risk.risk_for_module("offchain", SimpleNamespace(offchain=None))
              == "read" and
              risk.risk_for_module("offchain", SimpleNamespace(offchain="x"))
              == "state_change")
    finally:
        srv.shutdown()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
