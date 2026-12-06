#!/usr/bin/env python3
"""Behavioural tests for corpus coverage in the coverage ledger/report."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import coverage


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    with tempfile.TemporaryDirectory() as d:
        cov = coverage.Coverage(str(Path(d) / "coverage.json"), "test")
        cov.record("GET", "https://h.test/orders/42")
        cov.record("POST", "https://h.test/orders/42")

        findings = [
            {"id": "F-1", "module": "idor", "url": "https://h.test/orders/42",
             "request": {"method": "GET", "url": "https://h.test/orders/42",
                         "identity": "owner"}},
            {"id": "F-2", "module": "idor", "url": "https://h.test/orders/42",
             "request": {"method": "GET", "url": "https://h.test/orders/42",
                         "identity": "tester"}},
        ]
        view = cov.corpus_view(
            ["GET https://h.test/orders/1", "GET https://h.test/admin"],
            findings=findings)

        check("coverage transactions include origin",
              any(tx["request"]["url"] == "https://h.test/orders/42"
                  for tx in cov.transactions()))
        check("id-like paths fold for untested comparison",
              view["untested_endpoints"] == ["GET h.test/admin"])
        check("cross-role object from findings",
              view["inventory"]["cross_role_objects"].get("orders:42") ==
              ["owner", "tester"])
        check("inventory summary written by corpus_view",
              "cross_role_functions" in view["inventory"])

        section = coverage.Coverage.render_corpus_section(view)
        check("report lists untested endpoints",
              "Discovered but never requested" in section and
              "h.test/admin" in section)
        check("report lists cross-role objects", "Cross-role objects" in section)

        empty = cov.corpus_view(None, findings=None)
        check("no discovered routes is still a valid view",
              empty["untested_endpoints"] == [] and empty["transactions"] >= 2)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
