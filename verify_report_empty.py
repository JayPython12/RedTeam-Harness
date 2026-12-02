#!/usr/bin/env python3
"""A clean scan must still produce a report (coverage + methodology)."""
import json
import sys
import tempfile

sys.path.insert(0, ".")
import harness


def main():
    with tempfile.TemporaryDirectory() as tmp:
        md_path, json_path = harness.generate_report(
            [], tmp, ["https://clean.example"], selected_modules=["cors"])
        text = open(md_path).read()
        data = json.loads(open(json_path).read())
        paths = list((__import__("pathlib").Path(tmp) / "reports")
                     .glob("attack_paths_*.json"))
        ok = (
            "**Total Findings:** 0" in text
            and "## Methodology Coverage" in text
            and "## Inferred Attack Paths" in text
            and "No multi-step paths were inferred." in text
            and "API8" in text
            and data == []
            and len(paths) == 1
        )
        print(f"[{'PASS' if ok else 'FAIL'}] clean scan report: "
              f"findings={len(data)} paths_artifacts={len(paths)}")
        if not ok:
            print(text[:800])
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
