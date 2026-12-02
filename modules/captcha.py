#!/usr/bin/env python3
"""captcha.py - CAPTCHA enforcement audit, not a solver.

Passive: detect reCAPTCHA/hCaptcha/Turnstile/Friendly Captcha and the token field.
Active (opt-in): submit an owned action with:
  * token omitted
  * empty token
  * static/invalid token
  * replayed valid token
  * client-side-only field removal

A finding means the server accepted the action without a valid, single-use
token. Solving third-party CAPTCHAs is out of scope.

Config (--captcha captcha.json):
{
  "confirm": true,
  "allow_state_change": true,
  "path": "/api/register",
  "method": "POST",
  "transport": "json",
  "body": {"email": "test+{rand}@lab.test", "password": "Passw0rd!123"},
  "token_field": "captcha",
  "valid_token": "",
  "success": {"status": [200, 201], "regex": "success"}
}
"""
import json
import re
import secrets
from typing import List
from urllib.parse import urljoin

import requests

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()
FINDINGS = []
_SEEN = set()

PROVIDERS = [
    ("reCAPTCHA", re.compile(r"recaptcha|g-recaptcha|google\.com/recaptcha", re.I)),
    ("hCaptcha", re.compile(r"hcaptcha", re.I)),
    ("Cloudflare Turnstile", re.compile(r"turnstile|challenges\.cloudflare\.com", re.I)),
    ("Friendly Captcha", re.compile(r"friendlycaptcha|frc-captcha", re.I)),
]


def finding(severity, title, url, detail="", evidence="", confidence="confirmed"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "captcha", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:400],
         "confidence": confidence}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _render(value, variables):
    if isinstance(value, dict):
        return {k: _render(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, variables) for v in value]
    if isinstance(value, str):
        for k, v in variables.items():
            value = value.replace("{" + k + "}", str(v))
    return value


def _send(session, url, method, transport, body):
    if method == "GET":
        return session.get(url, timeout=15, verify=False)
    if transport == "json":
        return session.request(method, url, json=body, timeout=15, verify=False)
    return session.request(method, url, data=body, timeout=15, verify=False)


def _success(resp, spec):
    if resp is None:
        return False
    statuses = spec.get("status") or [200, 201, 202]
    if resp.status_code not in statuses:
        return False
    pattern = spec.get("regex")
    if pattern and not re.search(pattern, resp.text or "", re.I):
        return False
    return True


def _detect(session, base):
    try:
        r = session.get(base, timeout=12, verify=False)
    except Exception:  # noqa: BLE001
        return
    for name, pattern in PROVIDERS:
        if pattern.search(r.text or ""):
            finding("INFO", f"CAPTCHA detected: {name}", base,
                    "client-side widget present; server enforcement not proven")


def _active(base, cfg, session):
    if cfg.get("confirm") is not True or cfg.get("allow_state_change") is not True:
        print("[REFUSE] captcha: confirm and allow_state_change must be true",
              flush=True)
        return
    path = cfg.get("path") or "/"
    url = path if str(path).startswith(("http://", "https://")) else urljoin(base, path)
    method = str(cfg.get("method") or "POST").upper()
    transport = str(cfg.get("transport") or "json").lower()
    field = cfg.get("token_field") or "captcha"
    success = cfg.get("success") or {"status": [200, 201, 202]}
    variables = {"rand": secrets.token_hex(3)}
    base_body = _render(cfg.get("body") or {}, variables)

    cases = []
    omitted = dict(base_body); omitted.pop(field, None)
    cases.append(("token omitted", omitted))
    cases.append(("empty token", {**base_body, field: ""}))
    cases.append(("static invalid token", {**base_body, field: "invalid"}))
    valid = cfg.get("valid_token")
    for label, body in cases:
        try:
            r = _send(session, url, method, transport, body)
        except Exception:  # noqa: BLE001
            continue
        if _success(r, success):
            finding("HIGH", f"CAPTCHA bypass: {label} accepted", url,
                    f"server accepted action without a valid token ({label})",
                    (r.text or "")[:300])

    if valid:
        # First use is the control; only a second acceptance is replay.
        try:
            first = _send(session, url, method, transport,
                          {**base_body, field: valid})
        except Exception:  # noqa: BLE001
            first = None
        if _success(first, success):
            try:
                second = _send(session, url, method, transport,
                               {**base_body, field: valid})
            except Exception:  # noqa: BLE001
                second = None
            if _success(second, success):
                finding("HIGH", "CAPTCHA bypass: replayed token accepted", url,
                        "the same token was accepted twice",
                        (second.text or "")[:300])


def run(targets: List[str], captcha: str = None, auth_token: str = None):
    cfg = None
    if captcha:
        try:
            cfg = json.load(open(captcha))
        except Exception as e:  # noqa: BLE001
            print(f"[ERROR] captcha: cannot read config: {e}", flush=True)
            return []
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"
    for base in targets:
        ok, why = probe_reachable(session, base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue
        _detect(session, base)
        if cfg:
            _active(base, cfg, session)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
