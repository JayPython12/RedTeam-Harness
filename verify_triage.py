#!/usr/bin/env python3
"""Behavioural test for triage.py."""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

FINDINGS = [
    {"severity": "CRITICAL", "module": "authz",
     "title": "Cross-account access (BOLA): GET /api/orders/1",
     "url": "https://api.example/api/orders/1",
     "detail": "tester received the baseline data object",
     "evidence": '{"id":1,"owner":"alice"}'},
    {"severity": "CRITICAL", "module": "authz",
     "title": "Cross-account access (BOLA): GET /api/orders/1",
     "url": "https://api.example/api/orders/1",
     "detail": "duplicate of the above",
     "evidence": '{"id":1,"owner":"alice"}'},
    {"severity": "HIGH", "module": "race_engine",
     "title": "Race condition: 3 successes, expected 1 (POST /redeem)",
     "url": "https://api.example/redeem",
     "detail": "8 concurrent requests; invariant violated",
     "evidence": "[200,200,200]"},
]


def main():
    with tempfile.TemporaryDirectory() as d:
        fpath = os.path.join(d, "findings.json")
        with open(fpath, "w") as fh:
            json.dump(FINDINGS, fh)
        out = os.path.join(d, "triage")
        p = subprocess.run([sys.executable, os.path.join(HERE, "triage.py"),
                            fpath, "-o", out, "--program", "acme"],
                           capture_output=True, text=True, timeout=60)
        files = sorted(os.listdir(out)) if os.path.isdir(out) else []
        mds = [f for f in files if f.startswith("finding_")]
        summary = open(os.path.join(out, "SUMMARY.md")).read() if "SUMMARY.md" in files else ""
        first = open(os.path.join(out, "finding_01.md")).read() if mds else ""
        second = open(os.path.join(out, "finding_02.md")).read() if len(mds) > 1 else ""

        checks = {
            "exit 0": p.returncode == 0,
            "deduped to 2": len(mds) == 2,
            "candidate banner": "verify manually before submission" in first,
            "evidence included": 'owner":"alice' in first,
            "severity table": "| CRITICAL | 1 |" in summary and "| HIGH | 1 |" in summary,
            "second is race": "Race condition" in second,
            "remediation mapped": "Enforce object-level authorization" in first,
        }
        ok = all(checks.values())
        for name, val in checks.items():
            print(f"  [{'ok' if val else 'FAIL'}] {name}")
        print(f"[{'PASS' if ok else 'FAIL'}] triage: dedupe + candidate reports")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
