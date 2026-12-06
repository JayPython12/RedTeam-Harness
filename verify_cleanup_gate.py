#!/usr/bin/env python3
"""Behavioural tests for the triage cleanup and credential gates."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import credentials
import triage


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        ledger = d / "test_objects.json"
        ledger.write_text(json.dumps({
            "summary": {"total": 1, "active": 1, "deleted": 0},
            "objects": [{"identifier": "Customer:1", "status": "active"}],
        }))
        ok, errors, _ = triage.verify_cleanup(ledger)
        check("active test object blocks", not ok and "still active" in errors[0])

        ledger.write_text(json.dumps({
            "summary": {"total": 1, "active": 0, "deleted": 1},
            "objects": [{"identifier": "Customer:1", "status": "deleted"}],
        }))
        ok, errors, _ = triage.verify_cleanup(ledger)
        check("deleted test object passes", ok and not errors)

        ok, errors, _ = triage.verify_cleanup(d / "missing.json")
        check("missing cleanup ledger blocks", not ok and "missing" in errors[0])

        creds = d / "output" / "credentials.json"
        credentials.configure(creds)
        credentials.record("tok-1", platform="example",
                           permissions=["read"])
        ok, errors, _ = triage.verify_credentials(creds)
        check("live credential blocks", not ok and "still live" in errors[0])
        credentials.revoke("tok-1")
        ok, errors, _ = triage.verify_credentials(creds)
        check("revoked credential passes", ok and not errors)
        ok, errors, _ = triage.verify_credentials(d / "missing-creds.json")
        check("missing credential ledger blocks",
              not ok and "missing" in errors[0])

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
