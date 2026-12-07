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
from typing import List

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


def run(targets: List[str], auth_token: str = None, identities: str = None,
        authz: str = None):
    if not identities or not authz:
        print("[SKIP] authz: need --identities and --authz", flush=True)
        return []

    try:
        idents = identity.identities(identities)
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
