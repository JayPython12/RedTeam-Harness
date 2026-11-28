#!/usr/bin/env python3
"""Behavioural test for modules/agent_binding.py.

Mock server with two policies:
  vulnerable - accepts every action (no signer<->target binding)
  fixed      - accepts only if signer_address is authorized for target_address

Signature verification is real: when verify_kind is set the server rebuilds
the EIP-712 digest (Ticko tag-hash, or a generic typed_data template) and
recovers the signer. A mismatch is rejected with 400, so signing regressions
cannot pass vacuously.

Cases:
  1. payload: vulnerable + cross-account        -> CRITICAL
  2. payload: vulnerable + replay               -> HIGH
  3. payload: fixed + unauthorized signer       -> no findings
  4. payload: foreign target                    -> refused, zero POSTs
  5. payload: allow_state_change != true        -> refused, zero POSTs
  6. ticko:   valid signature, vulnerable       -> CRITICAL, sig_ok
  7. ticko:   valid signature, fixed            -> no findings, sig_ok
  8. ticko:   digest mismatch                   -> no findings, sig NOT ok
  9. generic: valid signature, vulnerable       -> CRITICAL, sig_ok
 10. generic: valid signature, fixed            -> no findings, sig_ok
 11. generic: digest mismatch                   -> no findings, sig NOT ok
"""
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import modules.agent_binding as AB  # noqa: E402

from eth_account import Account  # noqa: E402
from eth_account.messages import encode_typed_data  # noqa: E402

ZERO = "0x0000000000000000000000000000000000000000"

STATE = {
    "mode": "vulnerable",
    "posts": 0,
    "heads": 0,
    "authorized": {},
    "verify_kind": None,      # None | "ticko" | "generic"
    "tag": None,
    "params": None,
    "typed_data": None,
    "last_sig_ok": None,
}

TICKO_DOMAIN = {"name": "Ticko", "version": "1", "chainId": 84257,
                "verifyingContract": ZERO}


def _recover(signable, sig):
    sig_bytes = (bytes.fromhex(sig["r"][2:])
                 + bytes.fromhex(sig["s"][2:])
                 + bytes([int(sig["v"])]))
    return Account.recover_message(signable, signature=sig_bytes)


def _verify_signature(body):
    try:
        if STATE["verify_kind"] == "ticko":
            ah = AB.action_hash(STATE["tag"], STATE["params"])
            target = body.get("target_address")
            if target:
                types = {"Agent": [
                    {"name": "signerAddress", "type": "address"},
                    {"name": "targetAddress", "type": "address"},
                    {"name": "actionHash", "type": "bytes32"},
                    {"name": "nonce", "type": "uint64"},
                    {"name": "expiresAfter", "type": "uint64"},
                ]}
                msg = {"signerAddress": body["signer_address"],
                       "targetAddress": target, "actionHash": ah,
                       "nonce": body["nonce"],
                       "expiresAfter": body["expires_after"]}
            else:
                types = {"Agent": [
                    {"name": "signerAddress", "type": "address"},
                    {"name": "actionHash", "type": "bytes32"},
                    {"name": "nonce", "type": "uint64"},
                    {"name": "expiresAfter", "type": "uint64"},
                ]}
                msg = {"signerAddress": body["signer_address"],
                       "actionHash": ah, "nonce": body["nonce"],
                       "expiresAfter": body["expires_after"]}
            signable = encode_typed_data(domain_data=TICKO_DOMAIN,
                                         message_types=types,
                                         message_data=msg)
        elif STATE["verify_kind"] == "generic":
            td = STATE["typed_data"]
            ctx = {"signer_address": body["signer_address"],
                   "nonce": body["nonce"],
                   "expires_after": body["expires_after"],
                   "target_address": body.get("target_address")}
            domain = AB.substitute(td["domain"], ctx)
            message = AB.substitute(td["message"], ctx)
            signable = encode_typed_data(domain_data=domain,
                                         message_types=td["types"],
                                         message_data=message)
        else:
            return None, "no verification"

        rec = _recover(signable, body["signature"])
        return rec.lower() == body["signer_address"].lower(), rec
    except Exception as e:  # noqa: BLE001
        return False, f"error: {e}"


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

        if STATE["verify_kind"]:
            ok_sig, _detail = _verify_signature(body)
            STATE["last_sig_ok"] = ok_sig
            if not ok_sig:
                self._send(400, {"code": "10006", "msg": "bad signature",
                                 "data": None})
                return
        else:
            STATE["last_sig_ok"] = None

        if STATE["mode"] == "vulnerable":
            ok = True
        else:
            tgt = str(body.get("target_address", "")).lower()
            sig = str(body.get("signer_address", "")).lower()
            ok = sig in STATE["authorized"].get(tgt, set())

        if ok:
            self._send(200, {"code": "0", "msg": "", "data": {}})
        else:
            self._send(403, {"code": "10016", "msg": "not authorized",
                             "data": None})

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


A = "0x" + "a" * 40
B = "0x" + "b" * 40
AGENT = "0x" + "1" * 40
FOREIGN = "0x" + "c" * 40

# Hardhat account #1
PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"

ACTION_PARAMS = {
    "symbol_id": 20001,
    "is_buy": True,
    "order_type": "limit",
    "quantity": "0.001",
    "price": "1",
    "client_order_id": "verify-signed",
}

# Hyperliquid reference action + vector produced by hyperliquid-python-sdk.
HL_ACTION = {
    "type": "order",
    "orders": [{"a": 0, "b": True, "p": "100.0", "s": "0.01", "r": False,
                "t": {"limit": {"tif": "Gtc"}}}],
    "grouping": "na",
}
HL_NONCE = 1700000000000
HL_VECTOR = "c0c1c2ff1fe10fee8b63939a80533ba8b9d7a11711c46f1fd950e1c0292c280e"

# A non-Ticko protocol: plain typed data, its own domain and struct.
GENERIC_TD = {
    "domain": {"name": "MockPerp", "version": "1", "chainId": 1,
               "verifyingContract": ZERO},
    "types": {"Order": [
        {"name": "trader", "type": "address"},
        {"name": "nonce", "type": "uint64"},
        {"name": "expiresAfter", "type": "uint64"},
        {"name": "market", "type": "string"},
    ]},
    "primaryType": "Order",
    "message": {
        "trader": "{{signer_address}}",
        "nonce": "{{nonce}}",
        "expiresAfter": "{{expires_after}}",
        "market": "BTC-USD",
    },
}

GENERIC_BODY = {
    "signer_address": "{{signer_address}}",
    "target_address": "{{target_address}}",
    "nonce": "{{nonce}}",
    "expires_after": "{{expires_after}}",
    "signature": "{{signature}}",
}

# Temp profiles/ dir for name-resolution tests.
PROFILE_DIR = tempfile.mkdtemp()
with open(os.path.join(PROFILE_DIR, "mockperp.json"), "w") as _fh:
    json.dump({
        "kind": "typed_data",
        "typed_data": GENERIC_TD,
        "body_template": GENERIC_BODY,
    }, _fh)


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


def _base_cfg(port, owned):
    return {
        "endpoint": f"http://127.0.0.1:{port}/v1/orders",
        "method": "POST",
        "allow_state_change": True,
        "owned_addresses": owned,
        "success_http": [200, 201, 202],
        "success_codes": ["0"],
    }


def payload_cfg(port, owned, target, allow=True, replay=False):
    cfg = _base_cfg(port, owned)
    cfg["allow_state_change"] = allow
    cfg["actions"] = [{
        "label": "cross-account",
        "expect": "reject",
        "replay": replay,
        "body": body_for(target),
    }]
    return cfg


def ticko_cfg(port, owned, target, replay=False):
    cfg = _base_cfg(port, owned)
    cfg["signer"] = {"private_key_env": "AGENT_PRIVATE_KEY",
                     "profile": "ticko", "chain": "testnet",
                     "expires_minutes": 5}
    cfg["actions"] = [{
        "label": "ticko cross-account",
        "expect": "reject",
        "replay": replay,
        "action_tag": 7,
        "action_params": dict(ACTION_PARAMS),
        "target_address": target,
    }]
    return cfg


def generic_cfg(port, owned, target, replay=False):
    cfg = _base_cfg(port, owned)
    cfg["signer"] = {"private_key_env": "AGENT_PRIVATE_KEY",
                     "profile": "typed_data", "expires_minutes": 5}
    cfg["actions"] = [{
        "label": "generic cross-account",
        "expect": "reject",
        "replay": replay,
        "typed_data": GENERIC_TD,
        "target_address": target,
        "body_template": GENERIC_BODY,
    }]
    return cfg


def profile_cfg(port, owned, target, replay=False):
    """No inline typed_data: everything comes from profiles/mockperp.json."""
    cfg = _base_cfg(port, owned)
    cfg["signer"] = {"private_key_env": "AGENT_PRIVATE_KEY",
                     "profile": "mockperp", "expires_minutes": 5}
    cfg["actions"] = [{
        "label": "profile cross-account",
        "expect": "reject",
        "replay": replay,
        "target_address": target,
    }]
    return cfg


def profile_cli_cfg(port, owned, target):
    """No signer.profile at all — supplied via the agent_profile argument."""
    cfg = _base_cfg(port, owned)
    cfg["signer"] = {"private_key_env": "AGENT_PRIVATE_KEY",
                     "expires_minutes": 5}
    cfg["actions"] = [{
        "label": "cli profile cross-account",
        "expect": "reject",
        "target_address": target,
    }]
    return cfg


def run_case(name, port, cfg, want_findings, want_posts=None, want_sig=None,
             agent_profile=None):
    AB.FINDINGS.clear()
    STATE["posts"] = 0
    STATE["heads"] = 0
    STATE["last_sig_ok"] = None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        path = fh.name
    AB.run([f"http://127.0.0.1:{port}"], agent_payload=path,
           agent_profile=agent_profile)
    n = len(AB.FINDINGS)
    ok = n == want_findings
    if want_posts is not None:
        ok = ok and STATE["posts"] == want_posts
    if want_sig is not None:
        ok = ok and STATE["last_sig_ok"] is want_sig
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: findings={n} "
          f"(want {want_findings}) posts={STATE['posts']} "
          f"(want {want_posts if want_posts is not None else 'any'}) "
          f"sig_ok={STATE['last_sig_ok']} "
          f"(want {want_sig if want_sig is not None else 'any'})")
    return ok


def test_hyperliquid():
    h = AB.hl_action_hash(HL_ACTION, None, HL_NONCE, None)
    ok_hash = h.hex() == HL_VECTOR

    cfg = {
        "endpoint": "http://127.0.0.1:1/x",
        "allow_state_change": True,
        "owned_addresses": [A],
        "signer": {"profile": "hyperliquid", "chain": "testnet",
                   "private_key_env": "AGENT_PRIVATE_KEY"},
        "actions": [{"label": "hl", "action": HL_ACTION, "nonce": HL_NONCE}],
    }
    ok_shape = ok_sig = False
    try:
        body = AB._sign_action(cfg, cfg["actions"][0])
        ok_shape = set(body) >= {"action", "nonce", "signature", "vaultAddress"}
        domain = {"name": "Exchange", "version": "1", "chainId": 1337,
                  "verifyingContract": ZERO}
        types = {"Agent": [
            {"name": "source", "type": "string"},
            {"name": "connectionId", "type": "bytes32"},
        ]}
        msg = {"source": "b", "connectionId": h}
        signable = encode_typed_data(domain_data=domain, message_types=types,
                                     message_data=msg)
        rec = _recover(signable, body["signature"])
        ok_sig = rec.lower() == Account.from_key(PK).address.lower()
    except Exception as e:  # noqa: BLE001
        print(f"  hyperliquid error: {e}")

    ok = ok_hash and ok_shape and ok_sig
    print(f"[{'PASS' if ok else 'FAIL'}] hyperliquid: vector={ok_hash} "
          f"shape={ok_shape} sig={ok_sig}")
    return ok


def main():
    os.environ["AGENT_PRIVATE_KEY"] = PK
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    results = []

    # ── hyperliquid (verified against official SDK vector) ───────
    results.append(test_hyperliquid())

    # ── payload mode ──────────────────────────────────────────────
    STATE.update(mode="vulnerable", verify_kind=None, authorized={})
    results.append(run_case(
        "payload: vulnerable cross-account -> CRITICAL + replay HIGH",
        port, payload_cfg(port, [A, B], B, replay=True),
        want_findings=2, want_posts=2))

    STATE.update(mode="fixed", authorized={B: {B}})
    results.append(run_case(
        "payload: fixed unauthorized signer -> no findings",
        port, payload_cfg(port, [A, B], B),
        want_findings=0, want_posts=1))

    STATE.update(mode="vulnerable")
    results.append(run_case(
        "payload: foreign target refused, zero POSTs",
        port, payload_cfg(port, [A, B], FOREIGN),
        want_findings=0, want_posts=0))

    results.append(run_case(
        "payload: allow_state_change=false refused, zero POSTs",
        port, payload_cfg(port, [A, B], B, allow=False),
        want_findings=0, want_posts=0))

    # ── ticko profile ─────────────────────────────────────────────
    STATE.update(mode="vulnerable", verify_kind="ticko", authorized={},
                 tag=7, params=dict(ACTION_PARAMS))
    results.append(run_case(
        "ticko: valid signature, vulnerable -> CRITICAL",
        port, ticko_cfg(port, [A, B], B),
        want_findings=1, want_posts=1, want_sig=True))

    STATE.update(mode="fixed", authorized={B: {B}})
    results.append(run_case(
        "ticko: valid signature, fixed -> no findings",
        port, ticko_cfg(port, [A, B], B),
        want_findings=0, want_posts=1, want_sig=True))

    STATE.update(mode="vulnerable", params={"symbol_id": 99999})
    results.append(run_case(
        "ticko: digest mismatch rejected by server -> no findings",
        port, ticko_cfg(port, [A, B], B),
        want_findings=0, want_posts=1, want_sig=False))

    # ── generic typed_data profile ────────────────────────────────
    STATE.update(mode="vulnerable", verify_kind="generic",
                 typed_data=GENERIC_TD, authorized={})
    results.append(run_case(
        "generic: valid signature, vulnerable -> CRITICAL",
        port, generic_cfg(port, [A, B], B),
        want_findings=1, want_posts=1, want_sig=True))

    STATE.update(mode="fixed", authorized={B: {B}})
    results.append(run_case(
        "generic: valid signature, fixed -> no findings",
        port, generic_cfg(port, [A, B], B),
        want_findings=0, want_posts=1, want_sig=True))

    tampered = json.loads(json.dumps(GENERIC_TD))
    tampered["message"]["market"] = "ETH-USD"
    STATE.update(mode="vulnerable", typed_data=tampered)
    results.append(run_case(
        "generic: digest mismatch rejected by server -> no findings",
        port, generic_cfg(port, [A, B], B),
        want_findings=0, want_posts=1, want_sig=False))

    # ── profile file (name resolution + defaults) ─────────────────
    AB.PROFILE_DIR = PROFILE_DIR
    STATE.update(mode="vulnerable", verify_kind="generic",
                 typed_data=GENERIC_TD, authorized={})
    results.append(run_case(
        "profile file: name resolution + typed_data defaults -> CRITICAL",
        port, profile_cfg(port, [A, B], B),
        want_findings=1, want_posts=1, want_sig=True))

    STATE.update(mode="vulnerable", verify_kind="generic",
                 typed_data=GENERIC_TD, authorized={})
    results.append(run_case(
        "agent_profile argument overrides signer.profile -> CRITICAL",
        port, profile_cli_cfg(port, [A, B], B),
        want_findings=1, want_posts=1, want_sig=True,
        agent_profile="mockperp"))

    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
