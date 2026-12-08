#!/usr/bin/env python3
"""oauth_flow.py - authorization-code flow checks.

Covers the gaps a JWT-only audit misses:
  * redirect_uri bypass (open redirect / code theft)
  * missing state requirement (login CSRF)
  * PKCE downgrade (authorize with S256, exchange without verifier)

Config (--oauth oauth.json):

{
  "confirm": true,
  "authorize_path": "/oauth/authorize",
  "token_path": "/oauth/token",
  "client_id": "demo",
  "redirect_uri": "https://app.example/callback",
  "scope": "openid profile",
  "attacker": "evil.example",
  "allow_state_change": false,
  "headers": {}
}

Token exchange creates server state, so it runs only with allow_state_change.
"""
import base64
import hashlib
import json
from typing import List
from urllib.parse import urljoin, urlparse, parse_qs

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "oauth_flow", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _authorize(session, url, params):
    try:
        r = session.get(url, params=params, timeout=15, verify=False,
                        allow_redirects=False)
    except Exception:  # noqa: BLE001
        return None, ""
    return r, r.headers.get("Location", "")


def _host(url):
    return (urlparse(url).hostname or "").lower()


def _code(location):
    try:
        return (parse_qs(urlparse(location).query).get("code") or [None])[0]
    except Exception:  # noqa: BLE001
        return None


def run(targets: List[str], auth_token: str = None, oauth: str = None,
        oob=None):
    if not oauth:
        print("[SKIP] oauth_flow: no --oauth config", flush=True)
        return []
    try:
        with open(oauth) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] oauth_flow: cannot read config: {e}", flush=True)
        return []
    if cfg.get("confirm") is not True:
        print("[REFUSE] oauth_flow: confirm is not true", flush=True)
        return []

    allow_state = cfg.get("allow_state_change") is True
    client_id = cfg.get("client_id", "")
    redirect_uri = cfg.get("redirect_uri", "")
    scope = cfg.get("scope", "openid")
    attacker = cfg.get("attacker", "evil.example").lower()
    headers = cfg.get("headers") or {}

    for base in targets:
        ok, why = probe_reachable(requests.Session(), base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue
        auth_url = urljoin(base, cfg.get("authorize_path", "/oauth/authorize"))
        token_url = urljoin(base, cfg.get("token_path", "/oauth/token"))
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
        session.headers.update(headers)
        if auth_token:
            session.headers["Authorization"] = f"Bearer {auth_token}"

        # 1. redirect_uri bypass variants
        variants = {
            "attacker host": f"https://{attacker}/callback",
            "suffix": f"{redirect_uri}.{attacker}",
            "userinfo": f"https://{_host(redirect_uri)}@{attacker}/callback",
            "scheme-relative": f"//{attacker}/callback",
            "path traversal": f"{redirect_uri}/../../{attacker}",
            "query next": f"{redirect_uri}?next=https://{attacker}/",
            "backslash": f"https:\\\\{attacker}/callback",
            "encoded slash": f"https://{attacker}%2f.callback",
            "at confusion": f"https://{attacker}@{_host(redirect_uri)}/callback",
            "double slash": f"https://{attacker}//callback",
            "fragment": f"{redirect_uri}#@{attacker}",
            "port": f"https://{attacker}:443/callback",
            "trailing dot": f"https://{attacker}./callback",
        }
        oob_token = None
        if oob is not None:
            oob_token = oob.token("oauth")
            variants["oob callback"] = oob.url(oob_token)
        for label, variant in variants.items():
            r, loc = _authorize(session, auth_url, {
                "response_type": "code", "client_id": client_id,
                "redirect_uri": variant, "scope": scope, "state": "s1",
            })
            if r is None or not loc:
                continue
            if oob_token and (oob_token in loc or oob.payload in loc):
                finding("HIGH" if not _code(loc) else "CRITICAL",
                        "OAuth redirect_uri accepted OOB callback", auth_url,
                        "authorize redirected to an interactsh-controlled URI",
                        loc[:300])
                continue
            if attacker in (urlparse(loc).hostname or ""):
                code = _code(loc)
                if code:
                    finding("CRITICAL", f"OAuth redirect_uri bypass with code ({label})",
                            auth_url, f"code issued to attacker-controlled redirect",
                            loc[:300])
                else:
                    finding("HIGH", f"OAuth redirect_uri accepted ({label})",
                            auth_url, "authorize redirected off-origin", loc[:300])

        # 2. state requirement
        r, loc = _authorize(session, auth_url, {
            "response_type": "code", "client_id": client_id,
            "redirect_uri": redirect_uri, "scope": scope,
        })
        if r is not None and r.status_code in (301, 302, 303, 307) and _code(loc):
            finding("HIGH", "OAuth authorize does not require state", auth_url,
                    "authorization code issued without a state parameter",
                    loc[:300])

        # 3. PKCE downgrade (creates state; gated)
        if not allow_state:
            print("[SKIP] oauth_flow: PKCE token exchange needs allow_state_change",
                  flush=True)
            continue
        verifier = "v" * 64
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        r, loc = _authorize(session, auth_url, {
            "response_type": "code", "client_id": client_id,
            "redirect_uri": redirect_uri, "scope": scope, "state": "s2",
            "code_challenge": challenge, "code_challenge_method": "S256",
        })
        code = _code(loc)
        if not code:
            continue
        try:
            tr = session.post(token_url, data={
                "grant_type": "authorization_code", "code": code,
                "client_id": client_id, "redirect_uri": redirect_uri,
            }, timeout=15, verify=False)
        except Exception:  # noqa: BLE001
            continue
        if tr.status_code == 200 and "access_token" in (tr.text or ""):
            finding("CRITICAL", "OAuth PKCE not enforced", token_url,
                    "token exchanged without code_verifier after S256 challenge",
                    tr.text[:300])

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
