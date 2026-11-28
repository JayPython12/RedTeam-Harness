#!/usr/bin/env python3
"""agent_binding.py - verify that an agent / session signer is bound to the
account it acts for.

Payload-driven by design: this module never holds a private key. The
operator signs actions with their own wallet and supplies them in a JSON
file. Before anything is sent, three gates must pass:

  1. payload.allow_state_change == true
  2. every action body.target_address is listed in payload.owned_addresses
  3. payload.endpoint host is inside the scanned target set

Checks:
  * authorization - an action the server is expected to reject (agent not
    authorized for the target account, or target differs from the session)
    is accepted  -> CRITICAL (unauthorized state change).
  * replay - the same signed action is accepted twice -> HIGH (nonce /
    expiry not enforced).

Payload schema:
{
  "endpoint": "https://api.example.test/v1/trade/orders",
  "method": "POST",
  "allow_state_change": true,
  "owned_addresses": ["0x...", "0x..."],
  "success_http": [200, 201],
  "success_codes": ["0"],
  "actions": [
    {"label": "agent(A) -> target B", "expect": "reject",
     "replay": true, "body": { ...signed request body... }}
  ]
}
"""
import json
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
        body = act.get("body") or {}
        target = str(body.get("target_address", "")).lower()
        label = act.get("label", "action")

        if target not in owned:
            print(f"[REFUSE] agent_binding: {label}: target_address {target!r} "
                  f"is not in owned_addresses — not sent", flush=True)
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
