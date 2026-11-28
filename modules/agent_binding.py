#!/usr/bin/env python3
"""agent_binding.py - verify that an agent / session signer is bound to the
account it acts for.

Two modes, both gated:

  payload mode  - actions are supplied pre-signed ("body").
  signer mode   - actions carry action_tag + action_params; the module builds
                  the EIP-712 "Agent" typed data and signs locally with a key
                  read from an environment variable.

Signer mode never reads a key from config; only the *name* of the env var.
Before anything is sent, three gates must pass:

  1. payload.allow_state_change == true
  2. every resolved target_address is listed in payload.owned_addresses
  3. payload.endpoint host is inside the scanned target set

Checks:
  * authorization - an action the server is expected to reject (agent not
    authorized for the target account, or target differs from the session)
    is accepted  -> CRITICAL (unauthorized state change).
  * replay - the same signed action is accepted twice -> HIGH.

Payload schema:
{
  "endpoint": "https://api.example.test/v1/trade/orders",
  "method": "POST",
  "allow_state_change": true,
  "owned_addresses": ["0x...", "0x..."],
  "success_http": [200, 201],
  "success_codes": ["0"],
  "signer": {                       # optional; enables signer mode
    "private_key_env": "AGENT_PRIVATE_KEY",
    "chain": "testnet",             # or "mainnet", or explicit "chain_id"
    "expires_minutes": 10,
    "domain": { ... }               # optional override
  },
  "actions": [
    {"label": "agent(A) -> target B", "expect": "reject", "replay": true,
     "body": { ...pre-signed... }},
    {"label": "signed agent(A) -> target B", "expect": "reject",
     "action_tag": 7,
     "action_params": {"symbol_id": 20001, "is_buy": true, "...": "..."},
     "target_address": "0x...",     # optional; omit for no-target actions
     "extra_body": { ... }}         # optional
  ]
}
"""
import json
import os
import time
from typing import List
from urllib.parse import urlparse

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

try:
    from modules._differential import probe_reachable
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []

# Ticko action tags, recovered from the client bundle (EnableTradingGuard).
ACTION_TAGS = {
    "Deposit": 2,
    "PlaceOrder": 7,
    "CancelOrder": 8,
    "CancelAll": 9,
    "SetPositionMode": 10,
    "SetLeverage": 11,
    "ModifyOrder": 12,
    "ChaseOrder": 13,
    "UpdateMargin": 15,
    "BatchCancel": 16,
    "BatchOrder": 17,
    "BatchModify": 18,
}

# EIP-712 domain, recovered from useWalletSign-*.js
DOMAINS = {
    "mainnet": 84256,
    "testnet": 84257,
}
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"


def finding(severity, title, url, detail, evidence=""):
    f = {
        "module": "agent_binding",
        "severity": severity,
        "title": title,
        "url": url,
        "detail": detail,
        "evidence": evidence,
    }
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _host(url):
    return (urlparse(url).hostname or "").lower()


def _in_scope(host, targets):
    for t in targets:
        th = _host(t)
        if not th:
            continue
        if host == th or host.endswith("." + th):
            return True
    return False


def _accepted(resp, success_http, success_codes):
    """Return (accepted, reason). Honours a JSON envelope with a `code`
    field when present; otherwise falls back to HTTP status."""
    if resp.status_code not in success_http:
        return False, f"http {resp.status_code}"
    try:
        data = resp.json()
    except Exception:
        return True, f"http {resp.status_code} (non-json body)"
    if isinstance(data, dict) and "code" in data:
        code = str(data.get("code"))
        ok = code in success_codes
        return ok, f"http {resp.status_code} code={code} msg={data.get('msg', '')!r}"
    return True, f"http {resp.status_code}"


# ── local signer ────────────────────────────────────────────────────────────

def _sort_keys(obj):
    """Match the client's canonical serializer: recursively sort object keys,
    preserve array order."""
    if isinstance(obj, dict):
        return {k: _sort_keys(obj[k]) for k in sorted(obj)}
    if isinstance(obj, list):
        return [_sort_keys(v) for v in obj]
    return obj


def action_hash(tag, params):
    """keccak256( bytes([tag]) || utf8(compact_json(sorted_keys(params))) )."""
    from eth_utils import keccak
    serialized = json.dumps(_sort_keys(params), separators=(",", ":"),
                            ensure_ascii=False)
    return keccak(bytes([int(tag)]) + serialized.encode("utf-8"))


def _sign_action(cfg, act):
    from eth_account import Account
    from eth_account.messages import encode_typed_data

    sc = cfg.get("signer") or {}
    env_name = sc.get("private_key_env", "AGENT_PRIVATE_KEY")
    pk = os.environ.get(env_name)
    if not pk:
        raise RuntimeError(f"signer.private_key_env {env_name} is not set")

    account = Account.from_key(pk)

    chain = sc.get("chain", "testnet")
    chain_id = int(sc.get("chain_id") or DOMAINS.get(chain, DOMAINS["testnet"]))
    domain = sc.get("domain") or {
        "name": "Ticko",
        "version": "1",
        "chainId": chain_id,
        "verifyingContract": ZERO_ADDRESS,
    }

    tag = act.get("action_tag")
    if isinstance(tag, str) and tag in ACTION_TAGS:
        tag = ACTION_TAGS[tag]
    tag = int(tag)

    params = act.get("action_params") or {}
    target = act.get("target_address")

    now_ms = int(time.time() * 1000)
    nonce = int(act.get("nonce", now_ms))
    expires = int(act.get(
        "expires_after",
        now_ms + int(sc.get("expires_minutes", 10)) * 60_000,
    ))

    ah = action_hash(tag, params)

    if target:
        types = {"Agent": [
            {"name": "signerAddress", "type": "address"},
            {"name": "targetAddress", "type": "address"},
            {"name": "actionHash", "type": "bytes32"},
            {"name": "nonce", "type": "uint64"},
            {"name": "expiresAfter", "type": "uint64"},
        ]}
        message = {
            "signerAddress": account.address,
            "targetAddress": target,
            "actionHash": ah,
            "nonce": nonce,
            "expiresAfter": expires,
        }
    else:
        types = {"Agent": [
            {"name": "signerAddress", "type": "address"},
            {"name": "actionHash", "type": "bytes32"},
            {"name": "nonce", "type": "uint64"},
            {"name": "expiresAfter", "type": "uint64"},
        ]}
        message = {
            "signerAddress": account.address,
            "actionHash": ah,
            "nonce": nonce,
            "expiresAfter": expires,
        }

    signable = encode_typed_data(
        domain_data=domain, message_types=types, message_data=message)
    signed = Account.sign_message(signable, private_key=pk)

    signature = {
        "r": "0x" + int(signed.r).to_bytes(32, "big").hex(),
        "s": "0x" + int(signed.s).to_bytes(32, "big").hex(),
        "v": int(signed.v),
    }

    body = {
        "signer_address": account.address,
        **params,
        **(act.get("extra_body") or {}),
        "nonce": nonce,
        "expires_after": expires,
        "signature": signature,
    }
    if target:
        body["target_address"] = target
    return body


# ── runner ──────────────────────────────────────────────────────────────────

def run(targets: List[str], auth_token: str = None, agent_payload: str = None):
    if not agent_payload:
        print("[SKIP] agent_binding: no --agent-payload supplied", flush=True)
        return []

    try:
        with open(agent_payload) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] agent_binding: cannot read payload: {e}", flush=True)
        return []

    if cfg.get("allow_state_change") is not True:
        print("[REFUSE] agent_binding: allow_state_change is not true — "
              "refusing to submit state-changing actions", flush=True)
        return []

    owned = {str(a).lower() for a in cfg.get("owned_addresses", [])}
    if not owned:
        print("[REFUSE] agent_binding: owned_addresses is empty", flush=True)
        return []

    endpoint = cfg.get("endpoint", "")
    ep_host = _host(endpoint)
    if not ep_host or not _in_scope(ep_host, targets):
        print(f"[REFUSE] agent_binding: endpoint host {ep_host!r} is not in "
              f"scan scope {[_host(t) for t in targets]}", flush=True)
        return []

    scheme = urlparse(endpoint).scheme or "https"
    session = requests.Session()
    session.headers.update({
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)",
    })
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    origin = f"{scheme}://{urlparse(endpoint).netloc}"
    ok, why = probe_reachable(session, origin)
    if not ok:
        print(f"[SKIP] agent_binding: endpoint unreachable ({ep_host}) — {why}",
              flush=True)
        return []

    success_http = set(cfg.get("success_http", [200, 201, 202]))
    success_codes = {str(c) for c in cfg.get("success_codes", ["0"])}
    method = cfg.get("method", "POST").upper()

    for act in cfg.get("actions", []):
        label = act.get("label", "action")

        declared = act.get("target_address")
        if declared is not None and str(declared).lower() not in owned:
            print(f"[REFUSE] agent_binding: {label}: target_address "
                  f"{str(declared).lower()!r} is not in owned_addresses — "
                  f"not signed or sent", flush=True)
            continue

        body = act.get("body")
        if body is None:
            if "signer" not in cfg or act.get("action_tag") is None:
                print(f"[REFUSE] agent_binding: {label}: no pre-signed body "
                      f"and no signer/action_tag configured", flush=True)
                continue
            try:
                body = _sign_action(cfg, act)
            except Exception as e:  # noqa: BLE001
                print(f"[ERROR] agent_binding: {label}: signing failed: {e}",
                      flush=True)
                continue

        target = str(body.get("target_address", "")).lower()
        if target and target not in owned:
            print(f"[REFUSE] agent_binding: {label}: resolved target_address "
                  f"{target!r} is not in owned_addresses — not sent", flush=True)
            continue

        try:
            r = session.request(method, endpoint, json=body, timeout=20,
                                verify=False, allow_redirects=False)
        except requests.exceptions.RequestException as e:
            print(f"[SKIP] agent_binding: {label}: request failed: {e}",
                  flush=True)
            continue

        accepted, reason = _accepted(r, success_http, success_codes)
        expect = act.get("expect")

        if expect == "reject" and accepted:
            finding(
                "CRITICAL",
                f"Agent not bound to target account: {label}",
                endpoint,
                f"server accepted an action that should have been rejected ({reason})",
                r.text[:400],
            )

        if act.get("replay") and accepted:
            try:
                r2 = session.request(method, endpoint, json=body, timeout=20,
                                     verify=False, allow_redirects=False)
                accepted2, reason2 = _accepted(r2, success_http, success_codes)
            except requests.exceptions.RequestException as e:
                print(f"[SKIP] agent_binding: replay {label}: {e}", flush=True)
                continue
            if accepted2:
                finding(
                    "HIGH",
                    f"Replay accepted: {label}",
                    endpoint,
                    f"the same signed action was accepted twice ({reason2})",
                    r2.text[:400],
                )

        print(f"[*] agent_binding: {label}: {'accepted' if accepted else 'rejected'} "
              f"({reason})", flush=True)

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:], agent_payload=None))
