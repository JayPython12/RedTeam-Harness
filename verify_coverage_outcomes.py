#!/usr/bin/env python3
"""Behavioural test for evidence-backed coverage outcomes."""
import json
import sys
import tempfile

sys.path.insert(0, ".")
import coverage


def main():
    with tempfile.TemporaryDirectory() as d:
        path = f"{d}/coverage.json"
        cov = coverage.Coverage(path, engagement="outcome-test")
        cov.record_outcome("GET /api/orders/1", "BOLA read", "ruled_out",
                           "tester received 403 on the owner object")
        cov.record_outcome("POST /api/upload", "stored XSS", "needs_follow_up",
                           "retrieval page not reachable without a browser")
        ok1 = cov.outcome_summary()["ruled_out"] == 1 \
            and cov.outcome_summary()["needs_follow_up"] == 1
        print(f"[{'PASS' if ok1 else 'FAIL'}] outcomes recorded")

        # Duplicate surface/risk updates, does not append.
        cov.record_outcome("GET /api/orders/1", "BOLA read", "no_issue_found",
                           "re-tested after fix")
        ok2 = len(cov.outcomes) == 2
        print(f"[{'PASS' if ok2 else 'FAIL'}] duplicate surface/risk updates")

        for bad in (
            lambda: cov.record_outcome("x", "y", "vulnerable"),
            lambda: cov.record_outcome("x", "y", "ruled_out", ""),
        ):
            try:
                bad()
                ok3 = False
            except ValueError:
                ok3 = True
        print(f"[{'PASS' if ok3 else 'FAIL'}] validation (outcome + evidence)")

        cov.save()
        loaded = coverage.Coverage(path)
        ok4 = len(loaded.outcomes) == 2 and \
            loaded.outcome_summary()["no_issue_found"] == 1
        print(f"[{'PASS' if ok4 else 'FAIL'}] persistence/reload")

        manual = f"{d}/manual.json"
        json.dump({"outcomes": [
            {"surface": "GET /health", "risk_area": "info leak",
             "outcome": "not_applicable", "evidence": "public status endpoint"}
        ]}, open(manual, "w"))
        count = loaded.load_outcomes(manual)
        ok5 = count == 1 and loaded.outcome_summary()["not_applicable"] == 1
        print(f"[{'PASS' if ok5 else 'FAIL'}] load_outcomes file")

        section = loaded.render_outcome_section()
        ok6 = ("## Coverage Outcomes" in section
               and "ruled_out" in section and "BOLA read" in section
               and "Outcome summary" in section)
        print(f"[{'PASS' if ok6 else 'FAIL'}] report section")

    ok = all([ok1, ok2, ok3, ok4, ok5, ok6])
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
