#!/usr/bin/env python3
"""Behavioural test for case_ledger.py (hypothesis / evidence / verdict gate)."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import case_ledger as C


def _ev(case, hid, role, root, text=None):
    path = Path(root) / f"{role}-{hid}.txt"
    path.write_text(text or role)
    return case.evidence(hid, role, path, summary=role)


def main():
    results = []

    with tempfile.TemporaryDirectory() as d:
        case = C.Case(d).init()
        h1 = case.hypothesis("IDOR on /orders/{id}", origin="model",
                             revisit="need a second account")
        for role in ("observation", "reproduction", "impact"):
            _ev(case, h1, role, d)
        case.verdict(h1, "confirmed", rationale="replayed cleanly", finding="F-1")
        ok, errors, warnings = case.verify(report=True)
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] complete confirmed hypothesis "
              f"({len(errors)} errors, {len(warnings)} warnings)")

        # Missing impact must fail the report gate.
        h2 = case.hypothesis("Stale reset token")
        _ev(case, h2, "observation", d)
        _ev(case, h2, "reproduction", d)
        case.verdict(h2, "confirmed", finding="F-2")
        ok2, errors2, _ = case.verify(report=True)
        ok2 = not ok2 and any("missing evidence" in e for e in errors2)
        results.append(ok2)
        print(f"[{'PASS' if ok2 else 'FAIL'}] missing impact blocks report")

        # Provisional verdicts must fail the report gate.
        h3 = case.hypothesis("Possible SSRF")
        for role in ("observation", "reproduction", "impact"):
            _ev(case, h3, role, d)
        case.verdict(h3, "provisional", rationale="still checking")
        ok3, errors3, _ = case.verify(report=True)
        ok3 = not ok3 and any("provisional" in e for e in errors3)
        results.append(ok3)
        print(f"[{'PASS' if ok3 else 'FAIL'}] provisional blocks report")

        # Render includes confirmed evidence and the gate result.
        text = case.render()
        ok4 = ("## Confirmed findings" in text and h1 in text
               and "**Report gate:** FAIL" in text)
        results.append(ok4)
        print(f"[{'PASS' if ok4 else 'FAIL'}] render shows confirmed + gate")

        # Context is a short blackboard summary.
        ctx = case.context()
        ok5 = "Report gate:" in ctx and "confirmed=" in ctx
        results.append(ok5)
        print(f"[{'PASS' if ok5 else 'FAIL'}] context summary")

    # Tampering with an artifact must fail integrity even outside report mode.
    with tempfile.TemporaryDirectory() as d:
        case = C.Case(d).init()
        h = case.hypothesis("Tamper test")
        rec = _ev(case, h, "observation", d, text="original")
        case.verdict(h, "inconclusive")
        artifact = Path(d) / rec["path"]
        artifact.write_text("tampered")
        ok6, errors6, _ = case.verify(report=False)
        ok6 = not ok6 and any("hash mismatch" in e for e in errors6)
        results.append(ok6)
        print(f"[{'PASS' if ok6 else 'FAIL'}] artifact hash mismatch detected")

    # CLI smoke: init -> hypothesis -> verify.
    with tempfile.TemporaryDirectory() as d:
        rc1 = C.main(["init", d])
        rc2 = C.main(["hypothesis", d, "--text", "CLI hypothesis"])
        rc3 = C.main(["verify", d])
        ok7 = rc1 == 0 and rc2 == 0 and rc3 == 0
        results.append(ok7)
        print(f"[{'PASS' if ok7 else 'FAIL'}] CLI init/hypothesis/verify")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
