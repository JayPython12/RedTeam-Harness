#!/usr/bin/env python3
"""
oidc.py - Read-only OAuth 2.0 / OIDC / Keycloak metadata audit

GET-only. Discovers the authorization-server metadata (including realms
mounted on the application origin), then reports configuration weaknesses
and two high-value checks:

- redirect_uri not validated (authorization endpoint redirects to a canary)
- CORS reflection on the token / metadata endpoint

It never registers a client, creates an account, submits credentials, or
exchanges a code. Everything is discovery plus one canary authorization
request that is not followed.
"""

import base64
import json
import re
import sys
import uuid
from urllib.parse import urljoin, urlparse, parse_qs, urlencode

import requests

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()

FINDINGS = []

WELL_KNOWN_PATHS = [
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/auth/.well-known/openid-configuration",
    "/oauth/.well-known/openid-configuration",
    "/oauth2/.well-known/openid-configuration",
]

CANARY_HOST = "oidc-canary.invalid"
CANARY_REDIRECT = f"https://{CANARY_HOST}/callback"
REALM_RE = re.compile(r"/realms/([^/?#]+)/")


def finding(severity, title, url, detail="", evidence=""):
    entry = {"module": "oidc", "severity": severity, "title": title,
             "url": url, "detail": detail, "evidence": str(evidence)[:500]}
    FINDINGS.append(entry)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   {url}")
    if detail:
        print(f"   {detail[:200]}")


def _get(session, url, **kwargs):
    kwargs.setdefault("allow_redirects", False)
    kwargs.setdefault("timeout", 8)
    return session.get(url, verify=False, **kwargs)


def _origin(url):
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _json(response):
    try:
        return response.json()
    except Exception:
        return None


def _follow_to_auth(session, base_url):
    """Follow the app's login redirects and recover the auth request.

    Keycloak mounted on the app origin means the whole OIDC surface is in
    scope. The final URL carries client_id/redirect_uri/scope, which we reuse
    for validation checks instead of guessing.
    """
    try:
        response = session.get(base_url, verify=False, timeout=10,
                               allow_redirects=True)
    except Exception:
        return {}, None
    chain = list(response.history) + [response]
    realm = None
    params = {}
    for hop in chain:
        match = REALM_RE.search(hop.url or "")
        if match:
            realm = match.group(1)
        query = parse_qs(urlparse(hop.url or "").query)
        for key in ("client_id", "redirect_uri", "scope", "response_type"):
            if key in query and key not in params:
                params[key] = query[key][0]
    return params, realm


def _candidate_config_urls(base_url, realm):
    urls = [urljoin(base_url, path) for path in WELL_KNOWN_PATHS]
    origin = _origin(base_url)
    if realm:
        urls.insert(0, f"{origin}/realms/{realm}/.well-known/openid-configuration")
        urls.insert(1, f"{origin}/realms/{realm}/.well-known/oauth-authorization-server")
    urls.append(f"{origin}/realms/master/.well-known/openid-configuration")
    seen, unique = set(), []
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique


def discover(base_url, session, config):
    """Return (metadata, metadata_url, auth_params, realm)."""
    params, realm = _follow_to_auth(session, base_url)
    params.update({k: v for k, v in (config or {}).items() if v})
    if config and config.get("realm"):
        realm = config["realm"]

    for url in _candidate_config_urls(base_url, realm):
        try:
            response = _get(session, url)
        except Exception:
            continue
        if response.status_code != 200:
            continue
        data = _json(response)
        if isinstance(data, dict) and any(
                key in data for key in ("issuer", "authorization_endpoint",
                                        "token_endpoint", "jwks_uri")):
            print(f"   [+] OIDC metadata: {url}")
            return data, url, params, realm
    return None, None, params, realm


def audit_metadata(metadata, metadata_url):
    grants = [g.lower() for g in metadata.get("grant_types_supported") or []]
    if "implicit" in grants or "password" in grants:
        finding("LOW", "OIDC metadata advertises legacy grant types",
                metadata_url,
                f"grant_types_supported={grants}",
                "implicit/password grants bypass modern PKCE/consent controls.")

    pkce = [m.upper() for m in metadata.get("code_challenge_methods_supported") or []]
    if not pkce or "S256" not in pkce:
        finding("LOW", "OIDC metadata does not advertise PKCE S256",
                metadata_url, f"code_challenge_methods_supported={pkce}",
                "Public clients may fall back to a downgraded flow.")

    auth_methods = [m.lower() for m in
                    metadata.get("token_endpoint_auth_methods_supported") or []]
    if "none" in auth_methods:
        print("   [*] token endpoint accepts public clients (auth method 'none')")

    if metadata.get("registration_endpoint"):
        print("   [*] dynamic client registration advertised "
              "(not exercised, state change)")

    responses = [r.lower() for r in metadata.get("response_types_supported") or []]
    if any("token" in r and "code" not in r for r in responses):
        finding("LOW", "OIDC metadata allows implicit response types",
                metadata_url, f"response_types_supported={responses}",
                "Tokens can be returned in the URL fragment.")

    issuer = metadata.get("issuer") or ""
    if issuer and urlparse(issuer).netloc != urlparse(metadata_url).netloc:
        print(f"   [*] issuer host differs from discovery host: {issuer}")


def _rsa_bits(n_b64):
    try:
        raw = base64.urlsafe_b64decode(n_b64 + "=" * (-len(n_b64) % 4))
        return int.from_bytes(raw, "big").bit_length()
    except Exception:
        return None


def audit_jwks(metadata, session):
    jwks_uri = metadata.get("jwks_uri")
    if not jwks_uri:
        return
    try:
        response = _get(session, jwks_uri)
    except Exception:
        return
    data = _json(response)
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        return
    weak = []
    for key in data["keys"]:
        if key.get("kty") == "RSA" and key.get("n"):
            bits = _rsa_bits(key["n"])
            if bits and bits < 2048:
                weak.append((key.get("kid"), bits))
    print(f"   [*] JWKS: {len(data['keys'])} key(s) at {jwks_uri}")
    if weak:
        finding("MEDIUM", "OIDC signing key is weaker than 2048-bit RSA",
                jwks_uri, f"keys={weak}", "Undersized signing keys are factorable.")


def test_redirect_uri(metadata, metadata_url, params, session):
    auth_ep = metadata.get("authorization_endpoint")
    client_id = params.get("client_id")
    if not auth_ep or not client_id:
        print("   [~] redirect_uri check skipped: no client_id recovered")
        return
    scope = params.get("scope") or "openid"
    target_host = urlparse(auth_ep).hostname or ""
    variants = [
        ("exact canary", CANARY_REDIRECT),
        ("subdomain canary", f"https://{target_host}.{CANARY_HOST}/callback"),
        ("userinfo canary", f"https://{target_host}@{CANARY_HOST}/callback"),
        ("scheme-relative", f"//{CANARY_HOST}/callback"),
        ("query next", f"{CANARY_REDIRECT}?next=https://{target_host}/"),
        ("encoded slash", f"https://{CANARY_HOST}%2f.callback"),
    ]
    for label, redirect in variants:
        query = {
            "client_id": client_id,
            "response_type": "code",
            "scope": scope,
            "redirect_uri": redirect,
            "state": uuid.uuid4().hex,
            "nonce": uuid.uuid4().hex,
        }
        url = auth_ep + ("&" if "?" in auth_ep else "?") + urlencode(query)
        try:
            response = _get(session, url)
        except Exception:
            continue
        location = response.headers.get("Location") or ""
        host = urlparse(location).netloc
        if location and (host == CANARY_HOST or
                         host.endswith("." + CANARY_HOST)):
            finding(
                "HIGH", f"OIDC redirect_uri is not validated ({label})",
                auth_ep,
                f"client_id={client_id} redirect_uri={redirect} "
                f"-> {location[:160]}",
                "An attacker-controlled redirect_uri can receive authorization "
                "codes or access tokens.")
            return
        if response.status_code in (200, 400) and (
                "invalid redirect" in response.text.lower()
                or "invalid_redirect" in response.text.lower()):
            continue
        print(f"   [*] redirect_uri {label} not accepted "
              f"(status={response.status_code}, location={location[:80] or '-'})")

    end_session = metadata.get("end_session_endpoint")
    if end_session and client_id:
        query = {
            "client_id": client_id,
            "post_logout_redirect_uri": CANARY_REDIRECT,
            "state": uuid.uuid4().hex,
        }
        url = end_session + ("&" if "?" in end_session else "?") + urlencode(query)
        try:
            response = _get(session, url)
        except Exception:
            response = None
        location = (response.headers.get("Location") or "") if response else ""
        host = urlparse(location).netloc
        if location and (host == CANARY_HOST or
                         host.endswith("." + CANARY_HOST)):
            finding(
                "HIGH", "OIDC post_logout_redirect_uri is not validated",
                end_session,
                f"client_id={client_id} post_logout_redirect_uri={CANARY_REDIRECT} "
                f"-> {location[:160]}",
                "Logout can redirect to an attacker-controlled origin.")
        else:
            print("   [-] post_logout_redirect_uri canary not accepted")

def test_cors(endpoint, session, label="token endpoint"):
    if not endpoint:
        return
    origin = "https://example.com"
    try:
        response = _get(session, endpoint, headers={"Origin": origin})
    except Exception:
        return
    acao = response.headers.get("Access-Control-Allow-Origin")
    acac = (response.headers.get("Access-Control-Allow-Credentials") or "").lower()
    if acao != origin and not (acao == "*" and acac == "true"):
        return
    # Reflecting an origin is only credential theft when the endpoint
    # authenticates with cookies the browser sends automatically. OIDC token
    # and userinfo endpoints use bearer credentials held by JS, so a
    # reflection there is a posture note, not a HIGH.
    cookie_auth = bool(response.headers.get("Set-Cookie"))
    if acao == origin and acac == "true" and cookie_auth:
        finding("HIGH", f"CORS reflects arbitrary origin with credentials on {label}",
                endpoint, f"ACAO={acao} ACAC={acac}",
                "Any site can read cookie-authenticated responses from this endpoint.")
    elif acao == origin and acac == "true":
        finding("LOW", f"CORS reflects an arbitrary origin on {label} "
                       f"(bearer-auth; not exploitable without a token)",
                endpoint, f"ACAO={acao} ACAC={acac}")
    elif acao == "*" and acac == "true":
        finding("MEDIUM", f"CORS wildcard with credentials on {label}",
                endpoint, f"ACAO={acao} ACAC={acac}")
    elif acao == origin:
        finding("LOW", f"CORS reflects arbitrary origin on {label}",
                endpoint, f"ACAO={acao} ACAC={acac or '-'}")


def run(targets, oidc=None, module_timeout=120):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})

    config = {}
    if isinstance(oidc, str) and oidc:
        try:
            with open(oidc) as fh:
                config = json.load(fh)
        except Exception as exc:
            print(f"   [!] cannot read --oidc {oidc}: {exc}")
    elif isinstance(oidc, dict):
        config = oidc

    for base_url in targets:
        ok, reason = probe_reachable(session, base_url)
        if not ok:
            unreachable_report(__name__, base_url, reason)
            continue

        print(f"\n\033[1;35m[*] OIDC surface → {base_url}\033[0m")
        metadata, metadata_url, params, realm = discover(base_url, session, config)
        if realm:
            print(f"   [*] realm: {realm}")
        if not metadata:
            print("   [-] no OIDC metadata discovered")
            continue

        audit_metadata(metadata, metadata_url)
        audit_jwks(metadata, session)
        test_redirect_uri(metadata, metadata_url, params, session)
        test_cors(metadata.get("token_endpoint"), session, "token endpoint")
        test_cors(metadata.get("userinfo_endpoint"), session, "userinfo endpoint")

    return FINDINGS


if __name__ == "__main__":
    targets = sys.argv[1:] or ["http://localhost:8080"]
    results = run(targets)
    print(f"\n[+] {len(results)} findings")
    print(json.dumps(results, indent=2))
