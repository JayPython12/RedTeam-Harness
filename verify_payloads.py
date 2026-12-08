#!/usr/bin/env python3
"""Behavioural tests for the YAML payload catalog."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import payload_lib as P


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def main():
    results = []
    names = P.surfaces()
    results.append(check("catalog surfaces present",
                         {"xss", "sqli", "ssti", "ssrf", "cmd"} <= set(names)))
    xss = P.load("xss")
    results.append(check("xss loads", bool(xss) and all(r["surface"] == "xss" for r in xss)))
    modern = P.load("xss", tags="modern")
    results.append(check("tag filter applies",
                         bool(modern) and all("modern" in r["tags"] for r in modern)))
    safe = P.load("xss", profile="safe")
    results.append(check("safe profile excludes aggressive/non-read",
                         all(r["risk"] == "read" and "aggressive" not in r["tags"]
                             for r in safe)))
    ssti_safe = P.load("ssti", profile="safe")
    results.append(check("safe profile excludes destructive SSTI",
                         all(r["risk"] == "read" for r in ssti_safe)))
    metadata = P.load("ssrf", tags="metadata")
    results.append(check("metadata SSRF entries load",
                         bool(metadata) and all("metadata" in r["tags"]
                                                for r in metadata)))
    limited = P.load("ssrf", max_payloads=3)
    results.append(check("max_payloads is honoured", len(limited) == 3))

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "bad.yaml").write_text(
            "surface: bad\nentries:\n  - payload: nope\n")
        try:
            P.load("bad", root=root)
            bad_ok = False
        except P.PayloadError:
            bad_ok = True
        results.append(check("missing id is rejected", bad_ok))

        (root / "dup.yaml").write_text(
            "surface: dup\nentries:\n"
            "  - {id: a, payload: x}\n  - {id: b, payload: x}\n")
        try:
            P.load("dup", root=root)
            dup_ok = False
        except P.PayloadError:
            dup_ok = True
        results.append(check("duplicate payload is rejected", dup_ok))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
