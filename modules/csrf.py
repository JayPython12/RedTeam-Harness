#!/usr/bin/env python3
"""csrf.py - CSRF posture checks.

Passive: parse POST forms and flag forms without a recognised anti-CSRF token.
Active (opt-in): send a state-changing request with a forged Origin and no
token; a 2xx is reported as a candidate.

Config (--csrf csrf.json), active mode only:
{
  "confirm": true,
  "allow_state_change": true,
  "endpoints": [{"method": "POST", "path": "/api/settings",
                 "body": {"theme": "x"}}]
}
"""
import json
import re
from typing import List
from urllib.parse import urljoin, urlparse

import requests

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()
FINDINGS = []
_SEEN = set()

TOKEN_RE = re.compile(
    r"csrf|xsrf|_token|authenticity_token|requestverificationtoken|"
    r"anti[-_]?forgery|__requestverificationtoken", re.I)
FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)


def finding(severity, title, url, detail="", evidence="", confidence="candidate"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "csrf", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:400],
         "confidence": confidence}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _forms(base, session):
    try:
        r = session.get(base, timeout=12, verify=False)
    except Exception:  # noqa: BLE001
        return
    for form in FORM_RE.finditer(r.text or ""):
        tag = form.group(0)[:form.group(0).find(">") + 1]
        method = re.search(r'method=["\']?([a-z]+)', tag, re.I)
        action = re.search(r'action=["\']([^"\']*)', tag, re.I)
        if not method or method.group(1).lower() != "post":
            continue
        action_url = urljoin(base, action.group(1) if action else base)
        if urlparse(action_url).hostname != urlparse(base).hostname:
            continue
        names = []
        for inp in INPUT_RE.finditer(form.group(1)):
            name = re.search(r'name=["\']([^"\']+)', inp.group(0), re.I)
            if name:
                names.append(name.group(1))
        if not any(TOKEN_RE.search(n) for n in names):
            finding("MEDIUM", "POST form without CSRF token", action_url,
                    f"form fields: {', '.join(names[:8]) or '(none)'}",
                    tag[:200])


def _active(base, cfg, session):
    if cfg.get("confirm") is not True or cfg.get("allow_state_change") is not True:
        print("[REFUSE] csrf: confirm and allow_state_change must be true",
              flush=True)
        return
    for spec in cfg.get("endpoints") or []:
        path = spec.get("path") or spec.get("url")
        if not path:
            continue
        url = path if str(path).startswith(("http://", "https://")) else urljoin(base, path)
        method = str(spec.get("method") or "POST").upper()
        headers = {"Origin": cfg.get("origin", "https://evil.example"),
                   "Referer": cfg.get("referer", "https://evil.example/"),
                   **dict(spec.get("headers") or {})}
        body = spec.get("body") or {}
        try:
            r = session.request(method, url, json=body, headers=headers,
                                timeout=12, verify=False,
                                allow_redirects=False)
        except Exception:  # noqa: BLE001
            continue
        if 200 <= r.status_code < 300:
            finding("HIGH", f"CSRF: cross-origin {method} accepted", url,
                    "request had forged Origin and no anti-CSRF token",
                    (r.text or "")[:300], confidence="confirmed")


def run(targets: List[str], csrf: str = None, auth_token: str = None):
    cfg = None
    if csrf:
        try:
            cfg = json.load(open(csrf))
        except Exception as e:  # noqa: BLE001
            print(f"[ERROR] csrf: cannot read config: {e}", flush=True)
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
        _forms(base, session)
        if cfg:
            _active(base, cfg, session)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
