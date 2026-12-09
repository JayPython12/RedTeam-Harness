#!/usr/bin/env python3
"""Score the Broken Crystals PoC against the benchmark's expected issues."""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_EXPECTED = HERE.parent.parent / "expected" / "brokencrystals-expected.json"


def load(path):
    return json.loads(Path(path).read_text())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expected", default=str(DEFAULT_EXPECTED))
    ap.add_argument("--results", nargs="+", default=[
        str(HERE / "poc-results.json"),
        str(HERE / "poc-authz-results.json"),
    ])
    args = ap.parse_args()
    expected = load(args.expected)
    confirmed = {}
    for path in args.results:
        for item in load(path):
            if item.get("confirmed"):
                confirmed[item["name"]] = item

    want = {item["id"]: item for item in expected["expected"]}
    hit = sorted(set(want) & set(confirmed))
    miss = sorted(set(want) - set(confirmed))
    extra = sorted(name for name in set(confirmed) - set(want)
                   if not name.startswith("control_"))

    print(f"lab: {expected['lab']} (intentionally vulnerable: "
          f"{expected.get('intentionally_vulnerable')})")
    print(f"expected={len(want)} confirmed={len(hit)} "
          f"recall={len(hit) / len(want):.0%} precision_extra={len(extra)}")
    for name in hit:
        print(f"  HIT   {want[name]['severity']:8} {name}")
    for name in miss:
        print(f"  MISS  {want[name]['severity']:8} {name}")
    for name in extra:
        print(f"  EXTRA {name}")

    ok = not miss and not extra
    print("\nRESULT:", "ALL PASS" if ok else "INCOMPLETE")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
