#!/usr/bin/env python3
"""discovery.py - mutation fuzzing + differential anomaly detection.

This is not an oracle. It generates schema-aware mutations of a seed request and
flags response anomalies that correlate with real bugs:

  CRITICAL  mass-assignment echo - an injected privileged field (is_admin,
            role, verified, internal) comes back with the injected value.
  HIGH      5xx with stack/exception/SQL detail - unhandled input.
  HIGH      a mutant accepted (2xx) where the baseline was rejected.
  HIGH      a negative/zero numeric value accepted.

Novel bugs come from unexpected state and type handling, not from signatures.
Every finding is a candidate until a human confirms impact.

Config (--discovery discovery.json):

{
  "confirm": true,
  "allow_state_change": true,
  "max_mutations": 40,
  "requests": [
    {"method": "POST", "path": "/api/orders",
     "body": {"item": "x", "qty": 1}}
  ]
}
"""
import json
import re
from typing import List
from urllib.parse import urljoin

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []
PRIVILEGED = {"is_admin": True, "role": "admin", "verified": True,
              "internal": True}
ERROR_MARKERS = re.compile(
    r"traceback|exception|stack trace|at [\w.$]+\(|sqlstate|syntax error|"
    r"unhandled", re.I)


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "discovery", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _ok(r):
    return r is not None and 200 <= r.status_code < 300


def _mutants(body):
    out = []
    for key, val in body.items():
        if isinstance(val, bool):
            out.append((f"{key}=null", {**body, key: None}))
        elif isinstance(val, (int, float)):
            for v in (-1, 0, 10 ** 9, 0.0001, "NaN", None, "1"):
                out.append((f"{key}={v!r}", {**body, key: v}))
        elif isinstance(val, str):
            for v in (1, None, "", "A" * 512):
                out.append((f"{key}={v!r}", {**body, key: v}))
        out.append((f"drop {key}",
                    {k: v for k, v in body.items() if k != key}))
    for extra, val in PRIVILEGED.items():
        out.append((f"add {extra}={val!r}", {**body, extra: val}))
    return out


def _send(session, method, url, body, content_type=None):
    try:
        if method in ("GET", "HEAD", "OPTIONS"):
            return session.request(method, url, timeout=15, verify=False,
                                   allow_redirects=False)
        return session.request(method, url, json=body, timeout=15, verify=False,
                               allow_redirects=False)
    except Exception:  # noqa: BLE001
        return None


def _analyze(label, baseline, r, mutant, original, url):
    text = r.text or ""
    if r.status_code >= 500 and ERROR_MARKERS.search(text):
        finding("HIGH", f"Unhandled input: 5xx with error detail ({label})", url,
                f"status {r.status_code}", text[:300])
        return
    if not _ok(baseline) and _ok(r):
        finding("HIGH", f"Mutant accepted where baseline rejected ({label})", url,
                f"baseline {baseline.status_code} -> {r.status_code}", text[:300])
        return
    if not _ok(r):
        return
    try:
        data = r.json()
    except Exception:  # noqa: BLE001
        data = None
    if isinstance(data, dict):
        for field, value in PRIVILEGED.items():
            if field in data and field in mutant and data[field] == mutant[field]:
                finding("CRITICAL", f"Mass-assignment echo: {field} ({label})",
                        url, f"injected {field}={value!r} was echoed back",
                        text[:300])
                return
    for key, val in mutant.items():
        if key not in original:
            continue  # added field; the mass-assignment check covers those
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val <= 0:
            finding("HIGH", f"Negative/zero value accepted: {key}={val} ({label})",
                    url, "verify whether this affects balances or quantities",
                    text[:300])
            return


def run(targets: List[str], auth_token: str = None, discovery: str = None):
    if not discovery:
        print("[SKIP] discovery: no --discovery config", flush=True)
        return []
    try:
        with open(discovery) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] discovery: cannot read config: {e}", flush=True)
        return []
    if cfg.get("confirm") is not True:
        print("[REFUSE] discovery: confirm is not true", flush=True)
        return []

    cap = min(int(cfg.get("max_mutations", 40)), 200)
    allow_state = cfg.get("allow_state_change") is True

    for base in targets:
        ok, why = probe_reachable(requests.Session(), base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue

        for spec in cfg.get("requests", []):
            method = spec.get("method", "POST").upper()
            if method not in ("GET", "HEAD", "OPTIONS") and not allow_state:
                print(f"[SKIP] discovery: {method} {spec.get('path')} needs "
                      f"allow_state_change", flush=True)
                continue
            path = spec.get("path", "/")
            url = path if path.startswith(("http://", "https://")) else urljoin(base, path)
            body = spec.get("body") or {}

            session = requests.Session()
            session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
            if auth_token:
                session.headers["Authorization"] = f"Bearer {auth_token}"

            baseline = _send(session, method, url, body)
            if baseline is None:
                print(f"[skip] discovery: baseline failed for {path}", flush=True)
                continue

            for i, (label, mutant) in enumerate(_mutants(body)):
                if i >= cap:
                    break
                r = _send(session, method, url, mutant)
                if r is None:
                    continue
                _analyze(label, baseline, r, mutant, body, url)

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
