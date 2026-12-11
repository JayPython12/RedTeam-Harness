#!/usr/bin/env python3
"""authz.py - multi-identity differential authorization testing.

Finds the class that produces most critical bounties:
  BOLA / IDOR      - tester can read the owner's object
  BFLA / privesc   - low-privilege identity reaches admin-only functionality
  auth bypass      - anonymous request returns authenticated-equivalent data

Inputs (both JSON files):

  --identities identities.json
      {"identities": {
         "owner":  {"headers": {"Authorization": "Bearer <alice>"}},
         "tester": {"headers": {"Authorization": "Bearer <bob>"}},
         "admin":  {"headers": {"Authorization": "Bearer <admin>"}}}}

  --authz requests.json
      {"allow_state_change": false,
       "requests": [
         {"method": "GET", "path": "/api/orders/1", "expect": "owner_only"},
         {"method": "GET", "path": "/api/admin/users", "expect": "admin_only"},
         {"method": "GET", "path": "/api/me", "expect": "authenticated"},
         {"method": "GET", "path": "/api/shared/config", "expect": "shared"}]}

`shared` means both identities are legitimately allowed to read the same
object (team resources, org config). Identical JSON is not a finding; the
anonymous check still runs.

A finding is only CRITICAL when the response is JSON and matches the baseline
body. HTML shells that return 200 for everything are downgraded, not flagged
as critical - the SPA false-positive problem.
"""
import json
import re
from typing import List
from urllib.parse import urljoin, urlparse, parse_qsl, urlencode, urlunparse

import requests

import signing
from requests.packages.urllib3.exceptions import InsecureRequestWarning

import identity

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []


def finding(severity, title, url, detail="", evidence=""):
    f = {
        "module": "authz",
        "severity": severity,
        "title": title,
        "url": url,
        "detail": detail,
        "evidence": (evidence or "")[:500],
    }
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def annotate(method, url, identity, resp, confidence="confirmed"):
    """Attach the replay artifact to the most recent finding."""
    if not FINDINGS:
        return
    f = FINDINGS[-1]
    f["request"] = {"method": method, "url": url, "identity": identity}
    f["response"] = {"status": getattr(resp, "status_code", None),
                     "excerpt": (getattr(resp, "text", "") or "")[:300]}
    f["confidence"] = confidence


def _load(path):
    with open(path) as fh:
        return json.load(fh)


def _session(ident):
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    s.headers.update(identity.headers(ident))
    return s


def _call(base, spec, ident):
    method = spec.get("method", "GET").upper()
    path = identity.path(spec.get("path", "/"), ident)
    url = path if path.startswith(("http://", "https://")) else _join(base, path)
    if identity.unresolved(path):
        return url, None
    kwargs = {"timeout": 15, "verify": False, "allow_redirects": False,
              "headers": spec.get("headers") or {}}
    if "body" in spec:
        kwargs["json"] = identity.body(spec["body"], ident)
    params = identity.query(spec.get("query"), ident)
    if params:
        kwargs["params"] = params
    if ident and ident.get("signer"):
        try:
            signed = signing.sign_request(ident, {
                "method": method, "url": url,
                "headers": dict(kwargs.get("headers") or {}),
                "json": kwargs.get("json"), "data": kwargs.get("data"),
                "params": kwargs.get("params") or {},
            })
        except Exception as e:  # noqa: BLE001
            print(f"[ERROR] authz signer: {type(e).__name__}: {e}", flush=True)
            return url, None
        kwargs["headers"] = signed.get("headers") or {}
        if "json" in signed:
            kwargs["json"] = signed["json"]
        if "data" in signed:
            kwargs["data"] = signed["data"]
        if signed.get("params"):
            kwargs["params"] = signed["params"]
    try:
        return url, _session(ident).request(method, url, **kwargs)
    except Exception:  # noqa: BLE001
        return url, None


def _join(base, path):
    from urllib.parse import urljoin
    return urljoin(base, path)


def _ok(resp):
    return resp is not None and 200 <= resp.status_code < 300


def _json_eq(a, b):
    try:
        return a.json() == b.json()
    except Exception:  # noqa: BLE001
        return False


def _is_json(resp):
    if "json" in resp.headers.get("Content-Type", "").lower():
        return True
    try:
        resp.json()
        return True
    except Exception:  # noqa: BLE001
        return False


AUTO_ROUTE_LIMIT = 25
AUTO_SKIP = re.compile(
    r"/(public|shared|config|settings|health|status|version|locales?|"
    r"assets?|static|metrics|swagger|openapi)(/|$)", re.I)
OBJECT_PARAM = re.compile(
    r"(id|uid|uuid|guid|account|tenant|org|team|user|member|owner|order|"
    r"invoice|card|wallet|project|message|file|doc|item|product|report|"
    r"transaction|payment|email|username)", re.I)
VOLATILE_KEYS = {
    "timestamp", "createdat", "updatedat", "date", "time", "nonce",
    "requestid", "traceid", "csrf", "csrftoken", "expires", "expiresat",
    "issuedat", "iat", "exp", "jti", "sessionid",
}
SENSITIVE_KEYS = {
    "email", "phone", "address", "name", "fullname", "firstname", "lastname",
    "ssn", "dob", "birthdate", "balance", "amount", "iban", "card",
    "cardnumber", "token", "secret", "apikey", "password", "hash", "wallet",
    "privatekey", "seed", "kyc", "passport", "nationalid", "accountnumber",
}


def _norm(value):
    """Drop volatile fields and normalise UUID/timestamp strings."""
    if isinstance(value, dict):
        return {k: _norm(v) for k, v in value.items()
                if str(k).lower() not in VOLATILE_KEYS}
    if isinstance(value, list):
        return [_norm(v) for v in value]
    if isinstance(value, str):
        value = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\b", "<uuid>", value)
        return re.sub(r"\b\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?\b", "<ts>", value)
    return value


def _norm_eq(a, b):
    try:
        return _norm(a.json()) == _norm(b.json())
    except Exception:  # noqa: BLE001
        return False


def _sensitive(obj):
    found = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS and v not in (None, "", [], {}):
                found.add(str(k).lower())
            found |= _sensitive(v)
    elif isinstance(obj, list):
        for v in obj[:20]:
            found |= _sensitive(v)
    return found


def _object_route(path, params):
    if re.search(r"/\d+(?:/|$)", urlparse(path).path):
        return True
    if re.search(r"\$\{[^}]+\}", path):
        return True
    return any(OBJECT_PARAM.search(str(p)) for p in (params or []))


def _auto_url(base, route, ident):
    path = route.get("path") or route.get("url") or ""
    if not path:
        return None
    path = identity.path(path, ident)
    path = re.sub(r"\$\{[^}]+\}", "1", path)
    path = re.sub(r"\{[A-Za-z_][A-Za-z0-9_]*\}", "1", path)
    url = path if path.startswith(("http://", "https://")) else _join(base, path)
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query))
    for param in route.get("params") or []:
        if param in query:
            continue
        value = None
        if ident:
            value = ((ident.get("query") or {}).get(param)
                     or (ident.get("path_vars") or {}).get(param))
        query[param] = value if value is not None else "1"
    if query:
        url = urlunparse(parsed._replace(query=urlencode(query)))
    return url


def _auto_run(base, routes, owner, tester):
    """Conservative owner/tester/anonymous replay over discovered routes.

    Only object-shaped GET routes are tested. A BOLA is reported only when
    the tester receives owner-equivalent JSON **and** anonymous is denied, so
    public/shared resources cannot be flagged. A differing 2xx is only a
    HIGH candidate when it exposes known sensitive fields.
    """
    candidates = []
    for route in routes:
        method = str(route.get("method") or "GET").upper()
        if method not in ("GET", "HEAD"):
            continue
        raw_path = route.get("path") or route.get("url") or ""
        if not raw_path or AUTO_SKIP.search(urlparse(raw_path).path or raw_path):
            continue
        if not _object_route(raw_path, route.get("params")):
            continue
        candidates.append(route)
        if len(candidates) >= AUTO_ROUTE_LIMIT:
            break

    for route in candidates:
        method = str(route.get("method") or "GET").upper()
        url = _auto_url(base, route, owner)
        if not url:
            continue
        _, o_resp = _call(base, {"method": method, "path": url}, owner)
        if not _ok(o_resp):
            continue
        _, t_resp = _call(base, {"method": method, "path": url}, tester)
        _, a_resp = _call(base, {"method": method, "path": url}, None)

        if _ok(t_resp) and _is_json(o_resp) and _is_json(t_resp):
            if _norm_eq(o_resp, t_resp) and not _ok(a_resp):
                finding("CRITICAL",
                        f"Cross-identity access (BOLA auto): {method} {url}",
                        url,
                        "tester received owner-equivalent JSON; anonymous denied",
                        t_resp.text)
                annotate(method, url, "tester", t_resp)
            elif not _ok(a_resp):
                keys = _sensitive(t_resp.json())
                if keys:
                    finding("HIGH",
                            f"Cross-identity 2xx with sensitive fields "
                            f"(candidate): {method} {url}", url,
                            f"tester 2xx; fields={sorted(keys)[:8]}; "
                            f"anonymous denied", t_resp.text)
                    annotate(method, url, "tester", t_resp, "candidate")

        if _ok(a_resp) and _is_json(o_resp) and _is_json(a_resp) \
                and _norm_eq(o_resp, a_resp) and _sensitive(o_resp.json()):
            finding("CRITICAL",
                    f"Unauthenticated access (auto): {method} {url}", url,
                    "anonymous received owner-equivalent JSON with sensitive fields",
                    a_resp.text)
            annotate(method, url, "anonymous", a_resp)


def run(targets: List[str], auth_token: str = None, identities: str = None,
        authz: str = None, routes=None, auto_authz: bool = False):
    if not identities:
        print("[SKIP] authz: need --identities", flush=True)
        return []

    try:
        idents = identity.identities(identities)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] authz: cannot read identities: {e}", flush=True)
        return []

    if auto_authz:
        if not routes:
            print("[SKIP] authz: auto mode needs --routes or --auto-routes",
                  flush=True)
            return []
        owner, tester = idents.get("owner"), idents.get("tester")
        if not owner or not tester:
            print("[SKIP] authz: auto mode needs owner and tester identities",
                  flush=True)
            return []
        for base in targets:
            ok, why = probe_reachable(requests.Session(), base)
            if not ok:
                unreachable_report(__name__, base, why)
                continue
            print(f"[*] authz auto replay: {base} "
                  f"({min(len(routes), AUTO_ROUTE_LIMIT)} routes max)",
                  flush=True)
            _auto_run(base, routes, owner, tester)
        return FINDINGS

    if not authz:
        print("[SKIP] authz: need --authz (or --auto-authz)", flush=True)
        return []

    try:
        cfg = _load(authz)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] authz: cannot read config: {e}", flush=True)
        return []
    owner = idents.get("owner")
    tester = idents.get("tester")
    admin = idents.get("admin")
    allow_state = cfg.get("allow_state_change") is True
    specs = cfg.get("requests", [])

    for base in targets:
        ok, why = probe_reachable(requests.Session(), base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue

        for spec in specs:
            method = spec.get("method", "GET").upper()
            path = spec.get("path", "/")
            label = f"{method} {path}"

            if method not in ("GET", "HEAD", "OPTIONS") and not allow_state:
                print(f"[SKIP] authz: {label} needs allow_state_change", flush=True)
                continue

            expect = spec.get("expect", "owner_only")
            baseline = {"owner_only": owner, "admin_only": admin,
                        "authenticated": owner, "shared": owner}.get(expect)
            if not baseline:
                print(f"[SKIP] authz: {label} has no baseline identity for "
                      f"expect={expect}", flush=True)
                continue

            url, base_resp = _call(base, spec, baseline)
            if not _ok(base_resp):
                print(f"[skip] authz: {label}: baseline not 2xx "
                      f"({getattr(base_resp, 'status_code', None)})", flush=True)
                continue

            # cross-identity access. `shared` endpoints are expected to look
            # identical for both identities, so only the anonymous check runs.
            # A single-identity engagement has no tester: skip the cross-account
            # block and rely on the explicit anonymous check below.
            if expect != "shared" and tester is not None:
                _, t_resp = _call(base, spec, tester)
                if _ok(t_resp):
                    if _is_json(base_resp) and _json_eq(base_resp, t_resp):
                        read = method in ("GET", "HEAD", "OPTIONS")
                        if expect == "owner_only":
                            title = ("Cross-account access (BOLA)" if read
                                     else "Cross-account write (BOLA-write)")
                        else:
                            title = ("Privilege escalation (BFLA)" if read
                                     else "Privilege escalation write (BFLA-write)")
                        finding("CRITICAL", f"{title}: {label}", url,
                                f"tester identity received 2xx with baseline-equivalent JSON",
                                t_resp.text)
                        annotate(method, url, "tester", t_resp)
                    else:
                        finding("MEDIUM",
                                f"Cross-identity 2xx without body match: {label}", url,
                                "verify manually; response differed from the baseline",
                                t_resp.text)
                        annotate(method, url, "tester", t_resp, "candidate")

            # anonymous bypass
            _, a_resp = _call(base, spec, None)
            if _ok(a_resp) and _is_json(base_resp) and _json_eq(base_resp, a_resp):
                finding("CRITICAL", f"Unauthenticated access: {label}", url,
                        "anonymous request returned baseline-equivalent JSON",
                        a_resp.text)
                annotate(method, url, "anonymous", a_resp)

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
