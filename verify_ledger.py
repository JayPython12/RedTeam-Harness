#!/usr/bin/env python3
"""Behavioural test for ledger.py (test objects created on the target)."""
import csv
import json
import sys
import tempfile

sys.path.insert(0, ".")
import ledger


def main():
    with tempfile.TemporaryDirectory() as d:
        ledger.reset()
        ledger.configure(f"{d}/test_objects.json")
        ledger.record("order-123", kind="object", module="objects",
                      details={"endpoint": "/api/orders", "token": "SECRET"})
        ledger.record("upload-abc", kind="upload", module="upload_xss",
                      details={"filename": "x.svg"})
        ledger.mark_deleted("order-123")
        path = ledger.save()
        data = json.load(open(path))
        rows = {row["identifier"]: row for row in data["objects"]}
        ok1 = (rows["order-123"]["status"] == "deleted"
               and rows["upload-abc"]["status"] == "active"
               and data["summary"] == {"total": 2, "active": 1, "deleted": 1})
        print(f"[{'PASS' if ok1 else 'FAIL'}] record/mark/save")

        ok2 = "token" not in rows["order-123"]["details"]
        print(f"[{'PASS' if ok2 else 'FAIL'}] secrets filtered from details")

        with open(f"{d}/test_objects.csv") as fh:
            csv_rows = list(csv.DictReader(fh))
        ok3 = len(csv_rows) == 2 and any(r["identifier"] == "order-123" for r in csv_rows)
        print(f"[{'PASS' if ok3 else 'FAIL'}] CSV export")

        section = ledger.render_report_section()
        ok4 = ("## Test Objects" in section and "order-123" in section
               and "Cleanup:" in section)
        print(f"[{'PASS' if ok4 else 'FAIL'}] report section")

        ledger.reset()
        ledger.configure(f"{d}/empty.json")
        ledger.save()
        ok5 = "No test objects were recorded." in ledger.render_report_section()
        print(f"[{'PASS' if ok5 else 'FAIL'}] empty ledger is explicit")

    ok = all([ok1, ok2, ok3, ok4, ok5])
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
