#!/usr/bin/env python3
"""triage.py - turn harness findings into submission-ready candidate reports.

  python3 triage.py output/reports/findings_*.json -o triage/ --program acme

Deduplicates by (title, url, module), writes one Markdown per unique finding plus
a SUMMARY.md, and maps severity to a suggested CVSS band and remediation hint.

It does NOT verify. Every report is stamped as a candidate; reproduction and
impact confirmation are the operator's job.
"""
import argparse
import json
import os
import sys
from collections import Counter

import case_ledger
from redact import redact_finding

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_CVSS = {"CRITICAL": "9.0-10.0", "HIGH": "7.0-8.9", "MEDIUM": "4.0-6.9",
            "LOW": "0.1-3.9", "INFO": "0.0"}

REMEDIATION = {
    "authz": "Enforce object-level authorization on every request; bind the "
             "object owner to the authenticated subject server-side.",
    "graphql_authz": "Authorize at the resolver/field level, not only at the "
                     "GraphQL endpoint; enforce ownership per object.",
    "jwt_audit": "Verify signatures with a fixed algorithm allowlist; reject "
                 "alg=none; enforce exp/aud/iss; never trust header-derived keys.",
    "oauth_flow": "Exact-match redirect_uri against registered values; require "
                  "state; enforce PKCE code_verifier on exchange.",
    "race_engine": "Make check-and-act atomic (row lock, unique constraint, or "
                   "idempotency key); re-check invariants inside the transaction.",
    "flow_engine": "Enforce the workflow server-side; never trust client-supplied "
                   "amounts, totals, or step order.",
    "ssrf_proof": "Allowlist egress destinations; block link-local metadata; "
                  "require IMDSv2 and least-privilege instance roles.",
    "discovery": "Validate type, range and authorization server-side; do not "
                 "echo privileged fields.",
    "coverage_fuzz": "Validate type, range and authorization server-side; do not "
                     "echo privileged fields.",
}
DEFAULT_REMEDIATION = ("Validate input server-side and enforce authorization on "
                       "the affected object/action.")


def load(path):
    with open(path) as fh:
        data = json.load(fh)
    return data if isinstance(data, list) else data.get("findings", [])


def dedupe(findings):
    seen = set()
    out = []
    for f in findings:
        key = (str(f.get("fingerprint") or "") or
               (str(f.get("title", "")), str(f.get("url", "")),
                str(f.get("module", ""))))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def select(findings, confirmed_only=False, require_retest=False):
    """Apply reportability gates to already-deduped findings."""
    out = findings
    if confirmed_only:
        out = [f for f in out
               if str(f.get("confidence", "candidate")) == "confirmed"]
    if require_retest:
        out = [f for f in out
               if str((f.get("retest") or {}).get("status")) == "confirmed"]
    return out


def verify_cleanup(path="output/test_objects.json"):
    """Return (ok, errors, warnings) for the test-object cleanup ledger."""
    if not os.path.isfile(path):
        return False, [f"cleanup ledger missing: {path}"], []
    try:
        with open(path) as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        return False, [f"cannot read cleanup ledger {path}: {exc}"], []
    summary = data.get("summary") if isinstance(data, dict) else None
    if not isinstance(summary, dict):
        rows = data.get("objects", []) if isinstance(data, dict) else []
        summary = {"active": sum(1 for row in rows
                                 if isinstance(row, dict) and
                                 str(row.get("status")) == "active")}
    active = int(summary.get("active", 0) or 0)
    if active:
        return False, [f"{active} test object(s) are still active; clean up or "
                       f"record an explicit deferral before reporting"], []
    return True, [], []


def verify_credentials(path="output/credentials.json"):
    """Return (ok, errors, warnings) for live credentials in the ledger."""
    if not os.path.isfile(path):
        return False, [f"credential ledger missing: {path}"], []
    import credentials
    try:
        summary = credentials.summary_file(path)
    except Exception as exc:  # noqa: BLE001
        return False, [f"cannot read credential ledger {path}: {exc}"], []
    active = int(summary.get("active", 0) or 0)
    if active:
        return False, [f"{active} credential(s) are still live; revoke them "
                       f"before reporting"], []
    return True, [], []


def verify_evidence(findings, path="evidence"):
    """Run the traffic-bound evidence gate for confirmed findings."""
    import evidence
    return evidence.verify_traffic_evidence(findings, path)


def verify_report(case_dir="case", findings=None, require_reproduce=False):
    """Run the case-ledger exit gate. Returns (ok, errors, warnings).

    When `findings` is provided, every confirmed finding in that list must be
    covered by a confirmed hypothesis in the ledger (matched by finding id).
    """
    try:
        case = case_ledger.Case(case_dir)
        ok, errors, warnings = case.verify(
            report=True, require_reproduce=require_reproduce)
        if findings is not None:
            covered = case.confirmed_findings()
            missing = []
            for finding in findings:
                if str(finding.get("confidence", "candidate")) != "confirmed":
                    continue
                fid = str(finding.get("id") or finding.get("fingerprint") or "")
                if not fid or fid not in covered:
                    missing.append(fid or str(finding.get("title") or "?"))
            if missing:
                errors.append("confirmed findings not covered by case ledger: "
                              + ", ".join(missing[:10]))
                ok = False
        return ok, errors, warnings
    except Exception as exc:  # noqa: BLE001
        return False, [f"cannot verify case ledger: {exc}"], []


def render(f, idx):
    f = redact_finding(f)
    sev = str(f.get("severity", "INFO")).upper()
    module = f.get("module", "")
    return f"""# {idx}. {f.get('title', 'Untitled')}

> **Candidate finding - verify manually before submission.**

| Field | Value |
|---|---|
| ID | `{f.get('id', '')}` (fingerprint `{f.get('fingerprint', '')}`) |
| Severity | **{sev}** (suggested CVSS band {SEV_CVSS.get(sev, 'n/a')}) |
| Confidence | **{f.get('confidence', 'candidate')}** |
| Module | `{module}` |
| CWE | {f.get('cwe', 'n/a')} |
| WSTG | {', '.join(f.get('wstg') or []) or 'n/a'} |
| URL | `{f.get('url', '')}` |

## Summary

{f.get('detail', '') or '(no detail recorded)'}

## Remediation

{f.get('remediation', 'Validate input server-side and enforce authorization on the affected object/action.')}

## Evidence

```
{f.get('evidence', '') or '(no evidence captured)'}
```

## Reproduction

1. Authenticate with the affected account (see the identities used for the run).
2. Replay the request/step that produced the evidence above.
3. Observe: {f.get('detail', 'the behaviour described')}.
4. Confirm the asset is in scope and the impact is reachable by an attacker.

## Remediation

{REMEDIATION.get(module, DEFAULT_REMEDIATION)}

## Submission checklist

- [ ] Reproduced from a clean session
- [ ] Asset is in the program's scope
- [ ] No third-party data accessed or retained
- [ ] PoC included (not raw scanner output)
- [ ] Severity matches the program's tier language
"""


def main():
    ap = argparse.ArgumentParser(description="Dedupe findings into candidate reports")
    ap.add_argument("findings")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--program", default="")
    ap.add_argument("--confirmed-only", action="store_true",
                    help="drop candidate findings (e.g. raw scanner output)")
    ap.add_argument("--require-retest", action="store_true",
                    help="only include findings with retest.status=confirmed")
    ap.add_argument("--verify-report", action="store_true",
                    help="require a passing case-ledger report gate")
    ap.add_argument("--require-reproduce", action="store_true",
                    help="also require a reproduce evidence artifact per "
                         "confirmed hypothesis")
    ap.add_argument("--case", default="case",
                    help="case ledger directory for --verify-report")
    ap.add_argument("--require-traffic-evidence", action="store_true",
                    help="require verified bound traffic + verbatim report "
                         "quotes for every confirmed finding")
    ap.add_argument("--evidence", default="evidence",
                    help="evidence ledger directory for --require-traffic-evidence")
    ap.add_argument("--require-cleanup", action="store_true",
                    help="fail if any created test object is still active")
    ap.add_argument("--ledger", default="output/test_objects.json",
                    help="test-object ledger for --require-cleanup")
    ap.add_argument("--require-credentials-revoked", action="store_true",
                    help="fail if any credential in the ledger is still live")
    ap.add_argument("--credentials", default="output/credentials.json",
                    help="credential ledger for --require-credentials-revoked")
    args = ap.parse_args()

    findings = dedupe(load(args.findings))
    raw_count = len(findings)
    findings = select(findings, args.confirmed_only, args.require_retest)

    if args.require_traffic_evidence:
        ok, errors = verify_evidence(findings, args.evidence)
        if not ok:
            print("[FAIL] traffic evidence gate:")
            for error in errors:
                print(f"  - {error}")
            return 2
        print("[ok] traffic evidence gate passed")

    if args.verify_report:
        ok, errors, warnings = verify_report(
            args.case, findings, require_reproduce=args.require_reproduce)
        if not ok:
            print("[FAIL] case ledger report gate:")
            for error in errors:
                print(f"  - {error}")
            return 2
        for warning in warnings:
            print(f"[WARN] {warning}")
        print("[ok] case ledger report gate passed")

    gates = [
        ("cleanup", args.require_cleanup, verify_cleanup, args.ledger),
        ("credentials", args.require_credentials_revoked,
         verify_credentials, args.credentials),
    ]
    for label, enabled, verifier, path in gates:
        if not enabled:
            continue
        ok, errors, warnings = verifier(path)
        if not ok:
            print(f"[FAIL] {label} gate:")
            for error in errors:
                print(f"  - {error}")
            return 2
        for warning in warnings:
            print(f"[WARN] {warning}")
        print(f"[ok] {label} gate passed")

    os.makedirs(args.output, exist_ok=True)

    counts = Counter(str(f.get("severity", "INFO")).upper() for f in findings)
    ordered = sorted(findings, key=lambda f: SEV_ORDER.index(
        str(f.get("severity", "INFO")).upper())
        if str(f.get("severity", "INFO")).upper() in SEV_ORDER else 99)

    for i, f in enumerate(ordered, 1):
        with open(os.path.join(args.output, f"finding_{i:02d}.md"), "w") as fh:
            fh.write(render(f, i))

    lines = [f"# Triage summary" + (f" - {args.program}" if args.program else ""),
             "", "| Severity | Count |", "|---|---|"]
    for sev in SEV_ORDER:
        if counts.get(sev):
            lines.append(f"| {sev} | {counts[sev]} |")
    lines += ["", "| # | Severity | Module | Title |", "|---|---|---|---|"]
    for i, f in enumerate(ordered, 1):
        lines.append(f"| {i} | {f.get('severity')} | `{f.get('module')}` | "
                     f"{f.get('title', '').replace('|', '/')} |")
    lines += ["", "All entries are **candidates**. Verify each before submission."]
    with open(os.path.join(args.output, "SUMMARY.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")

    skipped = raw_count - len(findings)
    print(f"[ok] {len(findings)} unique findings -> {args.output} "
          f"({sum(counts.values())} raw, {skipped} gated)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
