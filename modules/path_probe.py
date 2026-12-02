#!/usr/bin/env python3
"""path_probe.py - opt-in API path discovery from a wordlist.

Read-only GET/HEAD probing with a soft-404 control. Reports reachable API
paths (2xx), protected paths (401/403) and redirects (301/302). Not a
vulnerability by itself; it is discovery input for authz/injection modules.

Usage:
  python3 harness.py -t https://api.example --scope scope.yaml \
    --wordlist wordlists/api.txt --modules paths
"""
import os
from typing import List
from urllib.parse import urljoin

import requests

try:
    from modules.soft404 import control as soft_control, is_soft_404
except ImportError:  # direct execution from modules/
    from soft404 import control as soft_control, is_soft_404

requests.packages.urllib3.disable_warnings()
FINDINGS = []
_SEEN = set()
STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
          ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4")
REACHABLE = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405}


def finding(severity, title, url, detail="", evidence="", confidence="candidate"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "path_probe", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:400],
         "confidence": confidence}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _load_paths(wordlist):
    if wordlist and os.path.exists(wordlist):
        with open(wordlist) as fh:
            paths = [line.strip() for line in fh if line.strip()
                     and not line.startswith("#")]
    else:
        paths = ["/api", "/api/v1", "/api/v2", "/api/v3", "/graphql",
                 "/openapi.json", "/swagger.json", "/admin", "/login"]
    out = []
    for p in paths:
        if not p.startswith("/"):
            p = "/" + p
        if p.lower().endswith(STATIC) or p in out:
            continue
        out.append(p)
    return out


def run(targets: List[str], wordlist: str = None, auth_token: str = None):
    paths = _load_paths(wordlist)
    print(f"[*] path_probe: {len(paths)} paths", flush=True)
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"
    for base in targets:
        try:
            ctrl = soft_control(session, base)
        except Exception:  # noqa: BLE001
            ctrl = None
        for path in paths:
            url = urljoin(base, path)
            try:
                r = session.get(url, timeout=8, verify=False,
                                allow_redirects=False)
            except Exception:  # noqa: BLE001
                continue
            if r.status_code not in REACHABLE:
                continue
            if r.status_code == 200 and is_soft_404(r, ctrl):
                continue
            ctype = (r.headers.get("Content-Type") or "").split(";")[0]
            detail = f"HTTP {r.status_code} {ctype or '(no type)'} {len(r.content)}B"
            if r.status_code in (200, 201, 204):
                finding("MEDIUM", f"Reachable API path: {path}", url, detail,
                        r.text[:200] if "json" in ctype else "")
            elif r.status_code in (401, 403):
                finding("LOW", f"Protected API path: {path}", url, detail)
            else:
                finding("LOW", f"API path redirects: {path}", url, detail)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
