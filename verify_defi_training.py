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

    field_skill = os.path.join(ROOT, "skills", "defi", "offchain-auth",
                               "SKILL.md")
    if not os.path.isfile(field_skill):
        errors.append("skills/defi/offchain-auth/SKILL.md missing")
    else:
        text = open(field_skill, encoding="utf-8").read()
        for needle in ("txDataHash", "control", "fork", "Origin",
                       "user_address", "WebSocket"):
            if needle not in text:
                errors.append(f"offchain-auth skill missing {needle}")
        if os.path.isfile(index):
            idx = open(index, encoding="utf-8").read()
            if "offchain-auth/SKILL.md" not in idx:
                errors.append("skills/defi/README.md missing field lesson link")
        if os.path.isfile(router):
            try:
                out2 = subprocess.run(
                    [sys.executable, router, "--hint",
                     "txDataHash signature replay", "--json"],
                    capture_output=True, text=True, timeout=30).stdout
                data2 = json.loads(out2)
                if not any(item.get("name") == "offchain-auth"
                           for item in data2.get("field_lessons") or []):
                    errors.append("router did not surface offchain-auth "
                                  "field lesson")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"field-lesson router failed: {exc}")

    if errors:
        print("FAIL")
        for e in errors:
            print(" -", e)
        return 1
    print("PASS: corpus, skills, router and derived rules are consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
