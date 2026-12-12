#!/usr/bin/env python3
"""
cors.py - CORS Misconfiguration Attack Module

Covers:
- Wildcard origin with credentials
- Null origin bypass
- Subdomain trust bypass
- Pre-domain bypass (evil.target.com)
- Post-domain bypass (target.com.evil.com)
- Special character injection in Origin
- Reflected origin (arbitrary origin allowed)
- DeFi: CORS on RPC/wallet endpoints
"""

import requests
import json
import os
import sys
import re
from urllib.parse import urlparse, urljoin
from typing import List, Dict

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()

FINDINGS = []

def finding(severity, title, url, payload_origin, evidence=""):
    f = {
        "module": "cors",
        "severity": severity,
        "title": title,
        "url": url,
        "payload_origin": payload_origin,
        "evidence": evidence
    }
    FINDINGS.append(f)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;36m",
             "INFO": "\033[0;36m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   URL:    {url}")
    print(f"   Origin: {payload_origin}")
    if evidence:
        print(f"   ACAO:   {evidence}")


def build_bypass_origins(target_url: str) -> List[Dict]:
    """Generate all CORS bypass origin payloads for a given target."""
    parsed = urlparse(target_url)
    domain = parsed.netloc  # e.g. api.target.com
    base_domain = ".".join(domain.split(".")[-2:])  # target.com

    payloads = [
        # Reflected / arbitrary origin
        {"label": "arbitrary origin", "origin": "https://evil.com"},
        {"label": "null origin", "origin": "null"},
        {"label": "null origin (file)", "origin": "null"},

        # Subdomain of target (target has wildcard subdomain trust)
        {"label": "pre-domain bypass", "origin": f"https://evil.{base_domain}"},
        {"label": "subdomain", "origin": f"https://subdomain.{base_domain}"},

        # Post-domain (attacker registers target.com.evil.com)
        {"label": "post-domain bypass", "origin": f"https://{base_domain}.evil.com"},
        {"label": "post-domain 2", "origin": f"https://{domain}.evil.com"},

        # Same domain, different protocol
        {"label": "HTTP downgrade", "origin": f"http://{domain}"},

        # Unicode / special chars
        {"label": "Unicode dot", "origin": f"https://evil。{base_domain}"},
        {"label": "Underscore", "origin": f"https://evil_{base_domain}"},

        # Port variations
        {"label": "non-standard port", "origin": f"https://{domain}:3000"},
        {"label": "localhost", "origin": "http://localhost"},
        {"label": "localhost:8080", "origin": "http://localhost:8080"},
        {"label": "127.0.0.1", "origin": "http://127.0.0.1"},

        # Scheme confusion
        {"label": "data uri", "origin": "data://"},
        {"label": "javascript scheme", "origin": "javascript://"},
        {"label": "file scheme", "origin": "file://"},
        {"label": "chrome-extension", "origin": "chrome-extension://abcdef"},
        {"label": "android-app", "origin": "android-app://com.evil"},
        {"label": "capacitor", "origin": "capacitor://evil"},

        # URL parser confusion
        {"label": "userinfo", "origin": f"https://{base_domain}@evil.com"},
        {"label": "userinfo reversed", "origin": f"https://evil.com@{base_domain}"},
        {"label": "fragment", "origin": f"https://evil.com#@{base_domain}"},
        {"label": "query", "origin": f"https://evil.com?{base_domain}"},
        {"label": "path suffix", "origin": f"https://evil.com/{base_domain}"},
        {"label": "semicolon", "origin": f"https://{base_domain};evil.com"},
        {"label": "comma", "origin": f"https://{base_domain},evil.com"},
        {"label": "space", "origin": f"https://{base_domain} evil.com"},
        {"label": "backslash", "origin": f"https://evil.com\\@{base_domain}"},
        {"label": "encoded dot", "origin": f"https://{base_domain}%2eevil.com"},
        {"label": "double encoded dot", "origin": f"https://{base_domain}%252eevil.com"},
        {"label": "trailing dot", "origin": f"https://{base_domain}."},
        {"label": "uppercase", "origin": f"https://{base_domain.upper()}"},
        {"label": "port 8443", "origin": f"https://{domain}:8443"},
        {"label": "http port 443", "origin": f"http://{domain}:443"},
        {"label": "https port 80", "origin": f"https://{domain}:80"},
        {"label": "ipv6 loopback", "origin": "http://[::1]"},
        {"label": "0.0.0.0", "origin": "http://0.0.0.0"},
        {"label": "localhost subdomain", "origin": "http://localhost.evil.com"},
    ]

    seen, out = set(), []
    for payload in payloads:
        origin = payload["origin"]
        if origin in seen:
            continue
        seen.add(origin)
        out.append(payload)
    return out[:32]


def analyze_cors_response(r: requests.Response, payload: Dict, url: str):
    """Check response headers for CORS misconfigurations."""
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
    acam = r.headers.get("Access-Control-Allow-Methods", "")
    acah = r.headers.get("Access-Control-Allow-Headers", "")

    origin = payload["origin"]
    label = payload["label"]

    # ACAC only has impact when the browser can attach a credential. A
    # response with no Set-Cookie (and no Cookie on the request) is usually a
    # public API; a reflected Origin is still a hardening issue, but calling
    # it CRITICAL/HIGH without credential evidence overstates impact.
    set_cookie = bool(r.headers.get("Set-Cookie"))
    request_cookie = bool(getattr(r.request, "headers", {}).get("Cookie"))
    credentialed = set_cookie or request_cookie

    # Wildcard with credentials — invalid in browsers; severity depends on
    # whether the endpoint actually has a browser credential to leak.
    if acao == "*" and acac == "true":
        if credentialed:
            finding("CRITICAL", "Wildcard CORS with credentials=true",
                    url, origin, f"ACAO: * | ACAC: true | Set-Cookie: yes")
        else:
            finding("LOW",
                    "CORS: wildcard with credentials=true, no cookie observed",
                    url, origin,
                    f"ACAO: * | ACAC: true | no Set-Cookie; browser rejects "
                    "this combination and the response is public")

    # Reflected arbitrary origin with credentials
    elif acao == origin and acac == "true":
        if not credentialed:
            finding("LOW",
                    f"CORS: reflected origin with credentials header, no "
                    f"cookie observed ({label})",
                    url, origin,
                    f"ACAO: {acao} | ACAC: {acac} | no Set-Cookie; response "
                    "is public/non-credentialed")
        else:
            if origin not in ["https://evil.com", "null"]:
                sev = "HIGH"
            else:
                sev = "CRITICAL"
            finding(sev, f"CORS: reflected origin with credentials ({label})",
                    url, origin, f"ACAO: {acao} | ACAC: {acac} | Set-Cookie: yes")

    # Null origin accepted with credentials
    elif acao == "null" and acac == "true":
        finding("HIGH", "CORS: null origin with credentials",
                url, "null", f"ACAO: null | ACAC: {acac}")

    # Origin reflected without credentials — lower severity
    elif acao == origin and acac != "true":
        if origin in ["https://evil.com"]:
            finding("MEDIUM", f"CORS: arbitrary origin reflected (no credentials) ({label})",
                    url, origin, f"ACAO: {acao}")

    # Overly permissive methods are only meaningful when CORS actually allows
    # the origin. A bare ACAM header with no ACAO is not a CORS policy.
    if acao and (acao == origin or acao == "*"):
        if "DELETE" in acam or "PUT" in acam:
            finding("INFO", "CORS preflight advertises write methods",
                    url, origin, f"ACAO: {acao} | ACAM: {acam}")


def test_cors_on_endpoint(url: str, session: requests.Session, with_credentials: bool = True):
    """Test all CORS bypass payloads on an endpoint."""
    payloads = build_bypass_origins(url)

    for payload in payloads:
        try:
            headers = {
                "Origin": payload["origin"],
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization, Content-Type",
            }

            # Preflight
            r_opt = session.options(url, headers=headers, verify=False,
                                    timeout=8, allow_redirects=False)
            analyze_cors_response(r_opt, payload, url)

            # Actual request
            r_get = session.get(url, headers={"Origin": payload["origin"]},
                                verify=False, timeout=8, allow_redirects=False)
            analyze_cors_response(r_get, payload, url)

        except Exception:
            pass


def discover_api_endpoints(url: str, session: requests.Session) -> List[str]:
    """Crawl for API endpoints to test CORS on."""
    endpoints = set([url])
    try:
        r = session.get(url, verify=False, timeout=10, allow_redirects=False)
        # Find API paths in body
        api_patterns = re.findall(r'["\'](/api/[a-zA-Z0-9/_\-]+)["\']', r.text)
        for path in api_patterns:
            endpoints.add(urljoin(url, path))

        # Look for endpoints returning JSON
        for path in ["/api/", "/api/v1/", "/api/v2/", "/graphql"]:
            endpoints.add(urljoin(url, path))
    except Exception:
        pass
    return list(endpoints)


def check_cors_policy(url: str, session: requests.Session):
    """Get the existing CORS policy details."""
    try:
        r = session.options(url, headers={"Origin": "https://test.com"},
                            verify=False, timeout=10, allow_redirects=False)
    except Exception:
        return
    print(f"\n  CORS headers on {url}:")
    for h in ["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
              "Access-Control-Allow-Methods", "Access-Control-Allow-Headers",
              "Vary"]:
        val = r.headers.get(h, "not set")
        print(f"    {h}: {val}")


# ─────────────────────────────────────────────────────────
# DeFi-specific: CORS on wallet/trading endpoints
# ─────────────────────────────────────────────────────────

DEFI_SENSITIVE_PATHS = [
    "/api/wallet",
    "/api/withdraw",
    "/api/transfer",
    "/api/trade",
    "/api/account/private",
    "/api/user/key",
    "/api/sign",
    "/api/transactions",
    "/api/balance",
    "/connect/walletconnect",
]

def test_defi_cors(base_url: str, session: requests.Session):
    """Test CORS specifically on DeFi-sensitive endpoints."""
    print(f"\033[1;35m[*] DeFi CORS probe on {base_url}\033[0m")
    for path in DEFI_SENSITIVE_PATHS:
        url = urljoin(base_url, path)
        try:
            # Quick check: does it respond?
            r = session.get(url, verify=False, timeout=5, allow_redirects=False)
            if r.status_code not in [404, 410]:
                check_cors_policy(url, session)
                test_cors_on_endpoint(url, session)
        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# CORS + CSRF Chaining Check
# ─────────────────────────────────────────────────────────

def test_cors_csrf_chain(url: str, session: requests.Session):
    """Check if CORS misconfiguration could be chained with CSRF."""
    evil_origin = "https://evil.com"
    try:
        r = session.post(url,
                         headers={"Origin": evil_origin,
                                  "Content-Type": "application/json"},
                         json={"test": "cors_csrf"},
                         verify=False, timeout=10, allow_redirects=False)
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
        csrf_token = r.headers.get("X-CSRF-Token", "")

        if acao == evil_origin and acac == "true":
            if not csrf_token:
                finding("CRITICAL", "CORS+CSRF chain: no CSRF token + reflected origin with creds",
                        url, evil_origin,
                        "Attacker can make cross-origin state-changing requests")
    except Exception:
        pass


# ─────────────────────────────────────────────────────────
# Main runner
# ─────────────────────────────────────────────────────────

def run(targets: List[str], auth_token: str = None, deep: bool = False,
        endpoints=None):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    for target in targets:
        ok, reason = probe_reachable(session, target)
        if not ok:
            unreachable_report(__name__, target, reason)
            continue

        print(f"\n\033[1;35m[*] CORS → {target}\033[0m")
        check_cors_policy(target, session)
        test_cors_on_endpoint(target, session)

        # Operator-supplied endpoints first. When present, skip the broad
        # defi/CSRF sweep so the module stays inside its budget.
        for ep in (endpoints or []):
            ep = str(ep).strip()
            if not ep:
                continue
            ep_url = (ep if ep.startswith(("http://", "https://"))
                      else urljoin(target, ep))
            print(f"\033[1;35m[*] CORS (seeded) → {ep_url}\033[0m")
            test_cors_on_endpoint(ep_url, session)

        if not endpoints:
            if os.environ.get("CORS_ALLOW_STATE_CHANGE") == "1":
                test_cors_csrf_chain(target, session)
            if os.environ.get("CORS_DEFI") == "1":
                test_defi_cors(target, session)

        if deep:
            discovered = discover_api_endpoints(target, session)
            for ep in discovered:
                if ep != target:
                    test_cors_on_endpoint(ep, session)

    return _dedupe(FINDINGS)


_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _dedupe(items):
    """One CORS finding per (issue, origin), keeping the worst severity.

    A wildcard policy is a host-wide property; reporting it once per crawled
    endpoint buries the signal under hundreds of duplicates.
    """
    best = {}
    for f in items:
        origin = urlparse(f.get("url", "")).netloc
        title = re.sub(r"\s*\([^)]*\)\s*$", "", str(f.get("title", "")))
        key = (title, origin)
        prev = best.get(key)
        if prev is None or _SEV_RANK.get(f.get("severity"), 9) < \
                _SEV_RANK.get(prev.get("severity"), 9):
            best[key] = f
    return list(best.values())


if __name__ == "__main__":
    targets = sys.argv[1:] or ["http://localhost:8080"]
    results = run(targets, deep=True)
    print(f"\n[+] {len(results)} findings")
    print(json.dumps(results, indent=2))
