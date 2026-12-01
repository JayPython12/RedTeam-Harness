#!/usr/bin/env python3
"""shadow_api.py - shadow / zombie API inventory (OWASP API9).

Compares live routes from discovery with OpenAPI specs, then probes older
version segments for auth regressions. Read-only: GET/OPTIONS only.

Config (--shadow shadow.json):

{
  "confirm": true,
  "specs": ["/openapi.json", "/swagger.json"],
  "routes": "/tmp/discovery/routes.json",
  "versions": ["v1", "v2", "v3", "beta", "alpha", "legacy", "old", "internal"],
  "max_variants": 40
}
"""
import json
import re
from collections import defaultdict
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
VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}
VERSION_RE = re.compile(r"/(v\d+|beta|alpha|legacy|old|internal)(?=/|$)", re.I)


def finding(severity, title, url, detail="", evidence="", request=None,
            response=None, confidence="candidate"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "shadow_api", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500],
         "confidence": confidence}
    if request:
        f["request"] = request
    if response:
        f["response"] = response
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _load_specs(session, base, specs):
    documented = defaultdict(set)
    for path in specs or []:
        url = path if str(path).startswith(("http://", "https://")) else urljoin(base, path)
        try:
            r = session.get(url, timeout=15, verify=False)
            spec = r.json()
        except Exception:  # noqa: BLE001
            continue
        for route, ops in (spec.get("paths") or {}).items():
            if isinstance(ops, dict):
                for verb in ops:
                    if str(verb).lower() in VERBS:
                        documented[route].add(str(verb).upper())
    return documented


def _load_routes(path, base):
    if not path:
        return []
    try:
        data = json.load(open(path))
    except Exception:  # noqa: BLE001
        return []
    routes = data.get("routes") if isinstance(data, dict) else data
    out = []
    for r in routes or []:
        if not isinstance(r, dict):
            continue
        p = r.get("path")
        if not p or not str(p).startswith("/"):
            continue
        out.append({"method": str(r.get("method") or "GET").upper(), "path": p,
                    "params": r.get("params") or []})
    return out


def _variants(path, versions, max_variants):
    m = VERSION_RE.search(path)
    if not m:
        return []
    current = m.group(1)
    out = []
    for v in versions:
        if v.lower() == current.lower():
            continue
        out.append(VERSION_RE.sub("/" + v, path, count=1))
        if len(out) >= max_variants:
            break
    return out


def _get(session, url, headers=None):
    try:
        return session.get(url, headers=headers or {}, timeout=15,
                           verify=False, allow_redirects=False)
    except Exception:  # noqa: BLE001
        return None


def _ok(resp):
    return resp is not None and 200 <= resp.status_code < 300


def _exposed(resp):
    return resp is not None and resp.status_code not in (401, 403, 404, 410)


def run(targets: List[str], shadow: str = None, identities: str = None,
        auth_token: str = None):
    if not shadow:
        print("[SKIP] shadow_api: no --shadow config", flush=True)
        return []
    try:
        cfg = json.load(open(shadow))
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] shadow_api: cannot read config: {e}", flush=True)
        return []
    if cfg.get("confirm") is not True:
        print("[REFUSE] shadow_api: confirm is not true", flush=True)
        return []

    versions = cfg.get("versions") or ["v1", "v2", "v3", "beta", "alpha",
                                       "legacy", "old", "internal"]
    max_variants = int(cfg.get("max_variants", 40))

    owner_headers = {}
    if identities:
        try:
            import identity
            idents = identity.identities(identities)
            owner_headers = identity.headers(idents.get("owner"))
        except Exception:  # noqa: BLE001
            pass
    if auth_token:
        owner_headers.setdefault("Authorization", f"Bearer {auth_token}")

    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})

    for base in targets:
        ok, why = probe_reachable(session, base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue

        documented = _load_specs(session, base, cfg.get("specs"))
        routes = _load_routes(cfg.get("routes"), base)
        if not routes:
            print("[skip] shadow_api: no routes file; only spec diff skipped", flush=True)
            continue

        # 1. Undocumented live routes / methods.
        for r in routes:
            path, method = r["path"], r["method"]
            if path not in documented:
                finding("MEDIUM", f"Undocumented API route: {method} {path}",
                        urljoin(base, path),
                        "route discovered from the app but absent from every spec",
                        "", request={"method": method, "url": urljoin(base, path)},
                        confidence="candidate")
            elif method not in documented[path]:
                finding("LOW", f"Undocumented method: {method} {path}",
                        urljoin(base, path),
                        f"spec documents {sorted(documented[path])}",
                        confidence="candidate")

        # 2. Version drift with an auth regression check.
        tested = set()
        for r in routes:
            for variant in _variants(r["path"], versions, max_variants):
                key = (variant, r["path"])
                if key in tested:
                    continue
                tested.add(key)
                old_url = urljoin(base, variant)
                cur_url = urljoin(base, r["path"])
                old_anon = _get(session, old_url)
                if not _exposed(old_anon):
                    continue
                cur_anon = _get(session, cur_url)
                old_owner = _get(session, old_url, owner_headers) if owner_headers else None
                cur_owner = _get(session, cur_url, owner_headers) if owner_headers else None

                auth_regression = (
                    old_owner is not None and _ok(old_owner)
                    and cur_owner is not None and _ok(cur_owner)
                    and cur_anon is not None and cur_anon.status_code in (401, 403)
                    and _ok(old_anon)
                )
                if auth_regression:
                    finding("HIGH", f"Legacy auth regression: {variant} vs {r['path']}",
                            old_url,
                            "old version returns data anonymously while the current "
                            "version requires auth",
                            (old_anon.text or "")[:400],
                            request={"method": "GET", "url": old_url,
                                     "identity": "anonymous"},
                            response={"status": old_anon.status_code,
                                      "excerpt": (old_anon.text or "")[:300]},
                            confidence="confirmed")
                else:
                    finding("MEDIUM", f"Legacy API version reachable: {variant}",
                            old_url,
                            f"{r['path']} has a live counterpart in an older/other version",
                            (old_anon.text or "")[:300],
                            request={"method": "GET", "url": old_url,
                                     "identity": "anonymous"},
                            response={"status": old_anon.status_code,
                                      "excerpt": (old_anon.text or "")[:300]},
                            confidence="candidate")

    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
