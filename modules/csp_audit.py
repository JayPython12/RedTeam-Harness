#!/usr/bin/env python3
"""csp_audit.py - Content-Security-Policy parser and weakness report.

Read-only. Reports policy weaknesses and concrete bypass hints; it does not
claim an XSS exists. Pair it with xss_context or a finding that already proves
injection.

Config (optional, --csp csp.json):

{"paths": ["/", "/app"], "headers": {}}
"""
import json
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


def finding(severity, title, url, detail="", evidence="", confidence="candidate"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "csp", "severity": severity, "title": title, "url": url,
         "detail": detail, "evidence": (evidence or "")[:400],
         "confidence": confidence}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def parse(policy):
    out = {}
    for part in (policy or "").split(";"):
        bits = part.strip().split()
        if not bits:
            continue
        out[bits[0].lower()] = [b.lower() for b in bits[1:]]
    return out


def _script_sources(directives):
    return directives.get("script-src") or directives.get("default-src") or []


def _report(url, policy):
    directives = parse(policy)
    sources = _script_sources(directives)
    joined = " ".join(sources)

    if not policy:
        finding("LOW", "No Content-Security-Policy header", url,
                "no CSP; any XSS executes without a policy barrier",
                "CSP header absent")
        return

    if not sources:
        finding("LOW", "CSP has no script-src/default-src", url,
                "scripts fall back to unrestricted loading", policy)
    else:
        if "'none'" in sources:
            finding("INFO", "CSP blocks scripts (script-src 'none')", url,
                    "strict script policy", policy)
        if "'unsafe-inline'" in sources:
            finding("MEDIUM", "CSP allows unsafe-inline scripts", url,
                    "inline HTML injection can execute if a sink exists",
                    policy)
        if "*" in sources:
            finding("MEDIUM", "CSP allows wildcard script sources", url,
                    "any host can serve script", policy)
        if "data:" in sources:
            finding("MEDIUM", "CSP allows data: scripts", url,
                    "data: script URLs can execute attacker markup", policy)
        if "'unsafe-eval'" in sources:
            finding("MEDIUM", "CSP allows unsafe-eval", url,
                    "eval/Function sinks can execute strings", policy)
        if "http:" in sources or "https:" in sources:
            finding("LOW", "CSP allows a broad URL scheme", url,
                    "any host on that scheme may serve script", policy)
        nonces = [s for s in sources if s.startswith("'nonce-")]
        hashes = [s for s in sources if s.startswith("'sha")]
        if nonces or hashes:
            finding("INFO", "CSP uses nonce/hash script allowlisting", url,
                    f"nonce={len(nonces)} hash={len(hashes)}", policy)

    if "object-src" not in directives:
        fallback = directives.get("default-src")
        if fallback is None:
            finding("LOW", "CSP missing object-src", url,
                    "legacy plugin/object injection is not restricted", policy)
        elif "'none'" not in fallback:
            # object-src falls back to default-src; this is a hardening note,
            # not an unrestricted-plugin finding.
            finding("INFO", "CSP object-src inherits default-src", url,
                    "set object-src 'none' to block plugins explicitly", policy)
    if "base-uri" not in directives:
        finding("LOW", "CSP missing base-uri", url,
                "a <base> tag can redirect relative script URLs", policy)
    if "frame-ancestors" not in directives:
        finding("LOW", "CSP missing frame-ancestors", url,
                "clickjacking/framing is not restricted by CSP", policy)


def run(targets: List[str], csp: str = None, auth_token: str = None):
    cfg = {}
    if csp:
        try:
            cfg = json.load(open(csp))
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] csp: cannot read config: {exc}", flush=True)
            return []
    paths = cfg.get("paths") or ["/"]
    headers = cfg.get("headers") or {}
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    for base in targets:
        ok, why = probe_reachable(session, base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue
        for path in paths:
            url = path if str(path).startswith(("http://", "https://")) else urljoin(base, path)
            try:
                resp = session.get(url, headers=headers, timeout=15, verify=False)
            except Exception as exc:  # noqa: BLE001
                print(f"[warn] csp: {url}: {exc}", flush=True)
                continue
            # CSP protects HTML documents. A JSON/API 401 has no scripts and
            # reporting "No Content-Security-Policy" for it is noise.
            ctype = (resp.headers.get("Content-Type") or "").lower()
            head = (resp.text or "").lstrip()[:32].lower()
            is_document = "text/html" in ctype or head.startswith(
                ("<!doctype html", "<html"))
            if not is_document:
                continue
            policy = resp.headers.get("Content-Security-Policy") or ""
            if not policy:
                policy = resp.headers.get("Content-Security-Policy-Report-Only") or ""
                if policy:
                    finding("INFO", "CSP is report-only", url,
                            "violations are reported but not enforced", policy[:300])
            _report(url, policy)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
