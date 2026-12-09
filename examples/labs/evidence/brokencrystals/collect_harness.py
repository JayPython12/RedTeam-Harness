#!/usr/bin/env python3
"""Collect harness detector findings for the Broken Crystals bench.

CLI reports cover XXE, SSTI, command execution, and authz. Path traversal and
open redirect are run at module level because the full injection module exceeds
its budget before those checks on this target. The output is redacted and
normalized by findings.finalize().
"""
import argparse
import glob
import json
import sys
from pathlib import Path

import requests

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import findings as F
import redact
import modules.injection as I


def read_reports(patterns):
    out = []
    for pattern in patterns:
        for path in glob.glob(pattern):
            out.extend(json.loads(Path(path).read_text()))
    return out


def module_checks(base):
    s = requests.Session()
    I.FINDINGS.clear()
    I.test_path_traversal(
        f"{base}/api/file?path=config/products/crystals/ruby.jpg&type=text/plain",
        s, [{"type": "get", "name": "path",
             "original": "config/products/crystals/ruby.jpg"}])
    lfi = list(I.FINDINGS)
    I.FINDINGS.clear()
    I.test_open_redirect(f"{base}/api/goto?url=https%3A%2F%2Fexample.com", s)
    redirect = list(I.FINDINGS)
    return lfi + redirect


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:3000")
    ap.add_argument("--reports", nargs="+", default=[
        "output/brokencrystals/xxe/reports/findings_*.json",
        "output/brokencrystals/ssti2/reports/findings_*.json",
        "output/brokencrystals/cmd4/reports/findings_*.json",
        "output/brokencrystals/authz-run/reports/findings_*.json",
    ])
    ap.add_argument("--out", default="examples/labs/evidence/brokencrystals/"
                                   "harness-findings.json")
    args = ap.parse_args()
    raw = read_reports(args.reports) + module_checks(args.base)
    final = redact.redact_all(F.finalize(raw))
    Path(args.out).write_text(json.dumps(final, indent=2))
    print(f"wrote {len(final)} findings to {args.out}")
    for f in final:
        print(f"  {f['severity']:8} {f.get('module')}  {f.get('title')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
