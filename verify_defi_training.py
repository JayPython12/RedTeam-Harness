#!/usr/bin/env python3
"""verify_defi_training.py - validate the 2025-2026 DeFi training corpus.

Checks:
  * incidents.jsonl is 2025-2026 only, has provenance, classes, and no
    upstream code/content fields;
  * the required skills exist and the index is present;
  * the derived rule ids are present in src_audit.py;
  * the router returns a skill for a known hint.

Run from the harness root:
  python3 verify_defi_training.py
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

import defi_training  # noqa: E402


def main():
    rc = defi_training.cmd_verify(None)
    errors = [] if rc == 0 else ["defi_training verify failed"]

    index = os.path.join(ROOT, "skills", "defi", "README.md")
    if not os.path.isfile(index):
        errors.append("skills/defi/README.md missing")
    router = os.path.join(ROOT, "skills", "defi", "route.py")
    if not os.path.isfile(router):
        errors.append("skills/defi/route.py missing")
    else:
        try:
            out = subprocess.run(
                [sys.executable, router, "--hint",
                 "oracle manipulation in a lending vault", "--json"],
                capture_output=True, text=True, timeout=30).stdout
            data = json.loads(out)
            if not data.get("route"):
                errors.append("router returned no route")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"router failed: {exc}")

    sources = os.path.join(ROOT, "knowledge", "defi_training", "SOURCES.md")
    if not os.path.isfile(sources):
        errors.append("SOURCES.md missing")

    if errors:
        print("FAIL")
        for e in errors:
            print(" -", e)
        return 1
    print("PASS: corpus, skills, router and derived rules are consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
