#!/usr/bin/env python3
"""retest.py - replay findings and record an explicit disposition.

A finding is only worth reporting if it still reproduces. This tool takes a
findings JSON produced by harness.py, replays each confirmed finding against
the same scope, and records:

  confirmed      2xx and the original evidence marker is still present
  endpoint_gone  404/410 - the endpoint or object is gone
  authz_changed  401/403 - access denied, but that alone is not "fixed"
  inconclusive   2xx without the marker, 5xx, timeout, or network error
  skipped        state-changing finding and --allow-state-change was not set
  out-of-scope   target no longer inside the engagement scope

Absence of a finding is never proof of remediation. ``fixed`` is deliberately
not emitted from a negative response; it needs tool-backed negative evidence.

Usage:
  python3 retest.py output/reports/findings_*.json \
    --scope scope.yaml --identities identities.json -o retest/
"""
import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urljoin

import requests

import identity
import scope as scope_mod


def _load_findings(paths):
    out = []
    for path in paths:
        data = json.load(open(path))
        if isinstance(data, dict):
            data = data.get("findings") or data.get("results") or []
        for f in data:
            if isinstance(f, dict):
                out.append(f)
    return out


def _marker(f):
    text = str(f.get("response", {}).get("excerpt")
               or f.get("evidence") or "")
    text = re.sub(r"\s+", " ", text).strip()
    return text[:80] if len(text) >= 8 else ""


def _identity_headers(idents, role):
    if not idents:
        return {}
    ident = idents.get(role) if role in ("owner", "tester", "admin") else None
    if ident is None:
        ident = idents.get("owner") or next(iter(idents.values()), None)
    return identity.headers(ident)


def retest(findings, scope_path, identities_path=None, allow_state_change=False,
           include_candidate=False, output_dir="retest", max_rps=5):
    if isinstance(scope_path, scope_mod.Scope):
        sc = scope_path
    else:
        sc = scope_mod.Scope.load(scope_path)
    idents = identity.identities(identities_path) if identities_path else {}
    rps = min(float(max_rps or 5), float(sc.max_rps or max_rps or 5))
    scope_mod.install_guard(sc, scope_mod.RateLimiter(rps))
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    results, confirmed = [], []

    if not include_candidate:
        findings = [f for f in findings
                    if str(f.get("confidence", "candidate")) == "confirmed"]

    for f in findings:
        request = f.get("request") or {}
        method = str(request.get("method") or f.get("method") or "GET").upper()
        url = request.get("url") or f.get("url") or ""
        role = request.get("identity") or "owner"
        marker = _marker(f)
        record = {"id": f.get("id"), "fingerprint": f.get("fingerprint"),
                  "title": f.get("title"), "url": url, "method": method,
                  "confidence": f.get("confidence")}
        if not url.startswith(("http://", "https://")):
            record.update(status="skipped", note="no absolute URL")
            results.append(record)
            continue
        if not sc.permits_url(url):
            record.update(status="out-of-scope", note="scope no longer permits URL")
            results.append(record)
            continue
        if method not in ("GET", "HEAD", "OPTIONS") and not allow_state_change:
            record.update(status="skipped", note="state-changing; pass --allow-state-change")
            results.append(record)
            continue

        headers = _identity_headers(idents, role)
        artifact = f.get("artifact") or {}
        if artifact.get("type") == "jwt" and artifact.get("token"):
            headers = dict(headers)
            headers["Authorization"] = f"Bearer {artifact['token']}"
        body = request.get("body")
        try:
            kwargs = {"headers": headers, "timeout": 15, "verify": False,
                      "allow_redirects": True}
            if body is not None:
                if isinstance(body, (dict, list)):
                    kwargs["json"] = body
                else:
                    kwargs["data"] = body
            t0 = time.monotonic()
            resp = session.request(method, url, **kwargs)
            elapsed = time.monotonic() - t0
        except Exception as e:  # noqa: BLE001
            record.update(status="inconclusive",
                          note=f"{type(e).__name__}: {e}")
            results.append(record)
            continue

        text = re.sub(r"\s+", " ", resp.text or "")
        marker_hit = bool(marker) and marker in text
        if resp.status_code in (404, 410):
            status, note = "endpoint_gone", f"HTTP {resp.status_code}"
        elif resp.status_code in (401, 403):
            status, note = "authz_changed", f"HTTP {resp.status_code}"
        elif 200 <= resp.status_code < 300 and marker_hit:
            status, note = "confirmed", "marker present"
        elif 200 <= resp.status_code < 300:
            status, note = "inconclusive", "2xx but evidence marker missing"
        else:
            status, note = "inconclusive", f"HTTP {resp.status_code}"

        record.update(status=status, http=resp.status_code, note=note,
                      elapsed=round(elapsed, 3),
                      artifact=(artifact.get("type") if artifact else None))
        results.append(record)
        if status == "confirmed":
            item = dict(f)
            item["retest"] = {k: record[k] for k in
                              ("status", "http", "note", "elapsed")}
            confirmed.append(item)
        print(f"[{status.upper():10}] {f.get('id', '?')} {method} {url} "
              f"({note})", flush=True)

    os.makedirs(output_dir, exist_ok=True)
    summary = {}
    for r in results:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    payload = {"generated": datetime.now(timezone.utc).isoformat(),
               "summary": summary, "results": results}
    with open(os.path.join(output_dir, "retest.json"), "w") as fh:
        json.dump(payload, fh, indent=2)
    with open(os.path.join(output_dir, "findings_confirmed.json"), "w") as fh:
        json.dump(confirmed, fh, indent=2)
    return payload, confirmed


def main():
    ap = argparse.ArgumentParser(description="Replay and confirm findings")
    ap.add_argument("findings", nargs="+", help="findings_*.json files")
    ap.add_argument("--scope", help="engagement scope file")
    ap.add_argument("--unscoped", "--no-scope", dest="unscoped",
                    action="store_true",
                    help="explicit open assessment (no in_scope host allowlist)")
    ap.add_argument("--identities", help="identities.json for replay headers")
    ap.add_argument("-o", "--output", default="retest")
    ap.add_argument("--allow-state-change", action="store_true",
                    help="replay POST/PUT/PATCH/DELETE findings")
    ap.add_argument("--include-candidate", action="store_true",
                    help="also replay findings marked candidate")
    ap.add_argument("--max-rps", type=float, default=5)
    args = ap.parse_args()

    try:
        sc = scope_mod.resolve_scope(args.scope, args.unscoped,
                                     engagement="retest")
    except Exception as e:  # noqa: BLE001
        print(f"[SCOPE] {e}", file=sys.stderr)
        return 2
    print(f"[SCOPE] {sc.summary()}")
    if sc.unscoped:
        print("[SCOPE] open mode: no in_scope host allowlist")
    findings = _load_findings(args.findings)
    payload, confirmed = retest(findings, sc, args.identities,
                                args.allow_state_change, args.include_candidate,
                                args.output, args.max_rps)
    print(f"\nretest: {payload['summary']}")
    print(f"confirmed findings: {len(confirmed)} -> "
          f"{os.path.join(args.output, 'findings_confirmed.json')}")
    blocked = len(scope_mod.BLOCKED)
    if blocked:
        print(f"[SCOPE] blocked {blocked} out-of-scope request(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
