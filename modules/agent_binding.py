#!/usr/bin/env python3
"""agent_binding.py - verify that an agent / session signer is bound to the
account it acts for.

Protocol-agnostic. Two signing paths:

  typed_data  (generic)  - the action supplies a full EIP-712 template
                           (domain/types/primaryType/message) with
                           {{placeholders}}, plus an optional body_template.
                           Works for any perp DEX that signs typed data.

  ticko       (profile)  - action_tag + action_params, hashed the way Ticko's
                           client does: keccak256(tagByte || sorted-json).

A profile is selected with signer.profile ("ticko" | "typed_data" | path to
a JSON profile). Keys are read only from an env var named in config.

Two modes overall:
  payload mode  - actions are supplied pre-signed ("body").
  signer mode   - actions carry action_tag/action_params or typed_data and are
                  signed locally.

Gates before anything is sent:
  1. payload.allow_state_change == true
  2. every resolved target_address is in payload.owned_addresses
  3. payload.endpoint host is inside the scanned target set

Checks:
  * authorization - an action expected to be rejected is accepted -> CRITICAL
  * replay        - the same signed action accepted twice -> HIGH

Placeholders usable in typed_data.message / body_template:
  {{signer_address}} {{nonce}} {{expires_after}} {{target_address}}
  {{signature}} {{signature.r}} {{signature.s}} {{signature.v}}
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

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"

TICKO_TAGS = {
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

PROFILES = {
    "ticko": {
        "kind": "ticko",
        "domain": {"name": "Ticko", "version": "1",
                   "verifyingContract": ZERO_ADDRESS},
        "chain_ids": {"mainnet": 84256, "testnet": 84257},
        "action_tags": TICKO_TAGS,
    },
    "typed_data": {"kind": "typed_data"},
}

# profiles/<name>.json is resolved relative to the repo root.
PROFILE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "profiles")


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


# ── templating ──────────────────────────────────────────────────────────────

def substitute(value, ctx):
    """Recursively replace exact-match "{{key}}" / "{{a.b}}" strings."""
    if isinstance(value, dict):
        return {k: substitute(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, ctx) for v in value]
    if isinstance(value, str) and value.startswith("{{") and value.endswith("}}"):
        key = value[2:-2].strip()
        cur = ctx
        for part in key.split("."):
            if not isinstance(cur, dict) or part not in cur:
                raise KeyError(f"unknown placeholder {{{{{key}}}}}")
            cur = cur[part]
        return cur
    return value


# ── profiles / typed data ───────────────────────────────────────────────────

def _load_profile_file(path):
    with open(path) as fh:
        prof = json.load(fh)
    prof.setdefault("kind", "ticko")
    return prof


def _profile(cfg):
    """Resolution order: explicit path, profiles/<name>.json, built-in, ticko."""
    sc = cfg.get("signer") or {}
    name = sc.get("profile") or "ticko"
    if os.path.exists(name):
        return _load_profile_file(name)
    candidate = os.path.join(PROFILE_DIR, f"{name}.json")
    if os.path.exists(candidate):
        return _load_profile_file(candidate)
    return PROFILES.get(name, PROFILES["ticko"])


def _sort_keys(obj):
    if isinstance(obj, dict):
        return {k: _sort_keys(obj[k]) for k in sorted(obj)}
    if isinstance(obj, list):
        return [_sort_keys(v) for v in obj]
    return obj


def action_hash(tag, params):
    """Ticko scheme: keccak256(bytes([tag]) || utf8(compact_json(sorted_keys)))."""
    from eth_utils import keccak
    serialized = json.dumps(_sort_keys(params), separators=(",", ":"),
                            ensure_ascii=False)
    return keccak(bytes([int(tag)]) + serialized.encode("utf-8"))


def hl_action_hash(action, vault_address, nonce, expires_after=None):
    """Hyperliquid: keccak256(msgpack(action) || nonce(8B) || vault || expires)."""
    import msgpack
    from eth_utils import keccak
    data = msgpack.packb(action)
    data += int(nonce).to_bytes(8, "big")
    if vault_address:
        raw = str(vault_address)
        data += b"\x01" + bytes.fromhex(raw[2:] if raw.startswith("0x") else raw)
    else:
        data += b"\x00"
    if expires_after is not None:
        data += b"\x00" + int(expires_after).to_bytes(8, "big")
    return keccak(data)


def _ticko_typed_data(cfg, act, account, nonce, expires):
    prof = _profile(cfg)
    sc = cfg.get("signer") or {}
    chain = sc.get("chain", "testnet")
    chain_id = int(sc.get("chain_id")
                   or prof.get("chain_ids", {}).get(chain, 84257))
    domain = {**prof.get("domain", {}), "chainId": chain_id}

    tag = act.get("action_tag")
    if isinstance(tag, str) and tag in prof.get("action_tags", {}):
        tag = prof["action_tags"][tag]
    tag = int(tag)

    params = act.get("action_params") or {}
    target = act.get("target_address")
    ah = action_hash(tag, params)

    if target:
        types = {"Agent": [
            {"name": "signerAddress", "type": "address"},
            {"name": "targetAddress", "type": "address"},
            {"name": "actionHash", "type": "bytes32"},
            {"name": "nonce", "type": "uint64"},
            {"name": "expiresAfter", "type": "uint64"},
        ]}
        message = {"signerAddress": account.address, "targetAddress": target,
                   "actionHash": ah, "nonce": nonce, "expiresAfter": expires}
    else:
        types = {"Agent": [
            {"name": "signerAddress", "type": "address"},
            {"name": "actionHash", "type": "bytes32"},
            {"name": "nonce", "type": "uint64"},
            {"name": "expiresAfter", "type": "uint64"},
        ]}
        message = {"signerAddress": account.address, "actionHash": ah,
                   "nonce": nonce, "expiresAfter": expires}

    return domain, types, "Agent", message


def _generic_typed_data(td, act, account, nonce, expires):
    ctx = {
        "signer_address": account.address,
        "nonce": nonce,
        "expires_after": expires,
        "target_address": act.get("target_address"),
    }
    domain = substitute(td.get("domain", {}), ctx)
    message = substitute(td.get("message", {}), ctx)
    return domain, td["types"], td.get("primaryType", "Order"), message


def _default_body(act, account, nonce, expires, signature):
    target = act.get("target_address")
    body = {
        "signer_address": account.address,
        **(act.get("action_params") or {}),
        **(act.get("extra_body") or {}),
        "nonce": nonce,
        "expires_after": expires,
        "signature": signature,
    }
    if target:
        body["target_address"] = target
    return body


def _has_signer_input(cfg, act):
    if (act.get("action_tag") is not None or "typed_data" in act
            or "action" in act):
        return True
    prof = _profile(cfg)
    return prof.get("kind") == "typed_data" and "typed_data" in prof


def _sign_hyperliquid(cfg, act, account, pk):
    from eth_account import Account
    from eth_account.messages import encode_typed_data

    sc = cfg.get("signer") or {}
    prof = _profile(cfg)
    now_ms = int(time.time() * 1000)
    nonce = int(act.get("nonce", now_ms))
    expires = act.get("expires_after")          # None means "no expiry field"
    vault = act.get("vault_address")
    action = act.get("action")
    if action is None:
        raise RuntimeError("hyperliquid action requires an 'action' object")

    connection_id = hl_action_hash(action, vault, nonce, expires)
    mainnet = (sc.get("chain") or "testnet") == "mainnet"
    source = prof.get("mainnet_source", "a") if mainnet else prof.get("testnet_source", "b")
    domain = prof.get("domain") or {
        "name": "Exchange", "version": "1", "chainId": 1337,
        "verifyingContract": ZERO_ADDRESS,
    }
    types = {"Agent": [
        {"name": "source", "type": "string"},
        {"name": "connectionId", "type": "bytes32"},
    ]}
    message = {"source": source, "connectionId": connection_id}

    signable = encode_typed_data(
        domain_data=domain, message_types=types, message_data=message)
    signed = Account.sign_message(signable, private_key=pk)
    signature = {
        "r": "0x" + int(signed.r).to_bytes(32, "big").hex(),
        "s": "0x" + int(signed.s).to_bytes(32, "big").hex(),
        "v": int(signed.v),
    }
    body = {
        "action": action,
        "nonce": nonce,
        "signature": signature,
        "vaultAddress": vault,
    }
    if expires is not None:
        body["expiresAfter"] = int(expires)
    return body


def _sign_action(cfg, act):
    from eth_account import Account
    from eth_account.messages import encode_typed_data

    sc = cfg.get("signer") or {}
    env_name = sc.get("private_key_env", "AGENT_PRIVATE_KEY")
    pk = sc.get("private_key") or os.environ.get(env_name)
    if not pk:
        raise RuntimeError(f"signer.private_key_env {env_name} is not set")

    account = Account.from_key(pk)

    prof = _profile(cfg)
    if prof.get("kind") == "hyperliquid":
        return _sign_hyperliquid(cfg, act, account, pk)

    now_ms = int(time.time() * 1000)
    nonce = int(act.get("nonce", now_ms))
    expires = int(act.get("expires_after",
                           now_ms + int(sc.get("expires_minutes", 10)) * 60_000))

    if "typed_data" in act:
        body_tpl = act.get("body_template")
        domain, types, primary, message = _generic_typed_data(
            act["typed_data"], act, account, nonce, expires)
    elif prof.get("kind") == "typed_data" and "typed_data" in prof:
        body_tpl = act.get("body_template", prof.get("body_template"))
        domain, types, primary, message = _generic_typed_data(
            prof["typed_data"], act, account, nonce, expires)
    else:
        body_tpl = None
        domain, types, primary, message = _ticko_typed_data(
            cfg, act, account, nonce, expires)

    signable = encode_typed_data(
        domain_data=domain, message_types=types, message_data=message)
    signed = Account.sign_message(signable, private_key=pk)

    signature = {
        "r": "0x" + int(signed.r).to_bytes(32, "big").hex(),
        "s": "0x" + int(signed.s).to_bytes(32, "big").hex(),
        "v": int(signed.v),
    }

    if body_tpl is not None:
        ctx = {
            "signer_address": account.address,
            "nonce": nonce,
            "expires_after": expires,
            "target_address": act.get("target_address"),
            "signature": signature,
            "signature.r": signature["r"],
            "signature.s": signature["s"],
            "signature.v": signature["v"],
        }
        return substitute(body_tpl, ctx)

    return _default_body(act, account, nonce, expires, signature)


# ── runner ──────────────────────────────────────────────────────────────────

def run(targets: List[str], auth_token: str = None, agent_payload: str = None,
        agent_profile: str = None):
    if not agent_payload:
        print("[SKIP] agent_binding: no --agent-payload supplied", flush=True)
        return []

    try:
        with open(agent_payload) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] agent_binding: cannot read payload: {e}", flush=True)
        return []

    if agent_profile:
        cfg.setdefault("signer", {})["profile"] = agent_profile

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
            if "signer" not in cfg or not _has_signer_input(cfg, act):
                print(f"[REFUSE] agent_binding: {label}: no pre-signed body "
                      f"and no signer input (action_tag/typed_data/profile)",
                      flush=True)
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
