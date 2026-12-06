#!/usr/bin/env python3
"""Re-derive headline harness counts from the code and compare with claims.json.

This is the local equivalent of T3MP3ST's ``verify-claims``: a claim that
cannot be recomputed from committed code should not ship.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, ".")
import case_ledger
import harness
import profiles
import risk
import tools
import verify_all

DEFAULT_PATH = Path(__file__).resolve().with_name("claims.json")


def compute():
    registry = tools.Registry.load()
    return {
        "modules": len(harness.MODULES),
        "stable_modules": len(set(profiles.STABLE)),
        "risk_classes": len(risk.RISK_ORDER),
        "case_roles": len(case_ledger.ROLES),
        "tools": len(registry.tools),
        "dangerous_tools": sum(1 for tool in registry.tools.values()
                               if tool["tier"] == "dangerous"),
        "verify_suites": len(verify_all.SUITES),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify harness count claims.")
    parser.add_argument("--claims", default=str(DEFAULT_PATH))
    parser.add_argument("--update", action="store_true",
                        help="rewrite claims.json with current counts")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    computed = compute()
    path = Path(args.claims)
    if args.update:
        path.write_text(json.dumps(computed, indent=2, sort_keys=True) + "\n")
        if args.json:
            print(json.dumps({"updated": str(path), "claims": computed}, indent=2))
        else:
            print(f"[ok] updated {path}")
            for key, value in sorted(computed.items()):
                print(f"  {key}: {value}")
        return 0

    if not path.is_file():
        print(f"[FAIL] claims file missing: {path}")
        return 1
    try:
        claimed = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        print(f"[FAIL] claims file invalid: {exc}")
        return 1
    if not isinstance(claimed, dict):
        print("[FAIL] claims file must contain an object")
        return 1

    mismatches = []
    rows = []
    for key in sorted(set(computed) | set(claimed)):
        actual = computed.get(key)
        claim = claimed.get(key)
        ok = actual == claim
        rows.append({"claim": key, "claimed": claim, "actual": actual, "ok": ok})
        if not ok:
            mismatches.append(f"{key}: claimed {claim!r}, actual {actual!r}")

    if args.json:
        print(json.dumps({"ok": not mismatches, "rows": rows,
                          "mismatches": mismatches}, indent=2, sort_keys=True))
    else:
        for row in rows:
            print(f"[{'PASS' if row['ok'] else 'FAIL'}] {row['claim']}: "
                  f"claimed={row['claimed']!r} actual={row['actual']!r}")
        if not mismatches:
            print("[ok] all claims re-derived")
    return 0 if not mismatches else 1


if __name__ == "__main__":
    sys.exit(main())
