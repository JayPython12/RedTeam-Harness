#!/usr/bin/env python3
"""Score harness findings against the Broken Crystals benchmark ground truth.

Defaults to the committed harness findings (not the PoC output). Required
expectations gate the run; documented gaps are reported separately so recall
is not pinned to whatever the harness already detects.
"""
import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
DEFAULT_EXPECTED = HERE.parent.parent / "expected" / "brokencrystals-expected.json"
DEFAULT_REPORT = HERE / "harness-findings.json"


def _path(finding):
    return str(finding.get("path") or urlparse(
        str(finding.get("url") or "")).path or "")


def matches(finding, spec):
    m = spec.get("match") or {}
    if m.get("module") and finding.get("module") != m["module"]:
        return False
    path = _path(finding)
    if m.get("path_contains") and m["path_contains"] not in path:
        return False
    if m.get("title_contains"):
        title = str(finding.get("title") or "").lower()
        if m["title_contains"].lower() not in title:
            return False
    if m.get("severity") and finding.get("severity") != m["severity"]:
        return False
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expected", default=str(DEFAULT_EXPECTED))
    ap.add_argument("--report", default=str(DEFAULT_REPORT),
                    help="harness findings JSON (not the PoC results)")
    args = ap.parse_args()
    expected = json.loads(Path(args.expected).read_text())
    findings = json.loads(Path(args.report).read_text())

    used = set()
    required_hit, required_miss = [], []
    gap_hit, gap_open = [], []

    for spec in expected["expected"]:
        match = None
        for idx, finding in enumerate(findings):
            if idx in used:
                continue
            if matches(finding, spec):
                match = (idx, finding)
                break
        if spec.get("required", False):
            if match:
                used.add(match[0])
                required_hit.append(spec)
            else:
                required_miss.append(spec)
        else:
            if match:
                used.add(match[0])
                gap_hit.append(spec)
            else:
                gap_open.append(spec)

    extras = [f for i, f in enumerate(findings) if i not in used]
    total = len(expected["expected"])
    covered = len(required_hit) + len(gap_hit)
    print(f"lab: {expected['lab']} (intentionally vulnerable: "
          f"{expected.get('intentionally_vulnerable')})")
    print(f"expected={total} required={len(required_hit) + len(required_miss)} "
          f"required_hit={len(required_hit)} gaps_open={len(gap_open)} "
          f"extras={len(extras)} total_recall={covered / total:.0%}")
    for spec in required_hit:
        print(f"  HIT   {spec['severity']:8} {spec['id']}")
    for spec in required_miss:
        print(f"  MISS  {spec['severity']:8} {spec['id']}  {spec.get('ref','')}")
    for spec in gap_hit:
        print(f"  GAP+  {spec['severity']:8} {spec['id']} (now detected)")
    for spec in gap_open:
        print(f"  GAP   {spec['severity']:8} {spec['id']}  {spec.get('ref','')}")
    for finding in extras:
        print(f"  EXTRA {finding.get('severity'):8} "
              f"{finding.get('module')}  {finding.get('title')}")

    gate = not required_miss and not extras
    print("\nRESULT:", "ALL PASS" if gate else "GATE FAIL")
    return 0 if gate else 1


if __name__ == "__main__":
    sys.exit(main())
