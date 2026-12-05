#!/usr/bin/env python3
import json, os, sys, tempfile
from pathlib import Path
sys.path.insert(0, ".")
import case_ledger as C
import triage as T


def _make_case(root, complete=False, finding_ids=("F-GATE",)):
    case = C.Case(root).init()
    for i, finding_id in enumerate(finding_ids):
        hid = case.hypothesis(f"Gate test {finding_id}")
        for role in ("observation", "reproduction"):
            path = Path(root) / f"{role}-{i}.txt"
            path.write_text(role)
            case.evidence(hid, role, path)
        if complete:
            path = Path(root) / f"impact-{i}.txt"
            path.write_text("impact")
            case.evidence(hid, "impact", path)
        case.verdict(hid, "confirmed", finding=finding_id)
    return case


def main():
    results = []
    findings = [
        {"severity": "HIGH", "title": "Scanner hit", "module": "nuclei",
         "url": "http://x/a", "confidence": "candidate"},
        {"severity": "CRITICAL", "title": "Confirmed BOLA", "module": "authz",
         "url": "http://x/b", "confidence": "confirmed", "id": "F-GATE"},
        {"severity": "HIGH", "title": "Retested", "module": "authz",
         "url": "http://x/c", "confidence": "confirmed", "id": "F-RETEST",
         "retest": {"status": "confirmed"}},
    ]
    a = T.select(findings, confirmed_only=True)
    b = T.select(findings, require_retest=True)
    c = T.select(findings, confirmed_only=True, require_retest=True)
    ok = (len(a) == 2 and len(b) == 1 and len(c) == 1
          and b[0]["title"] == "Retested")
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] confirmed/retest gates: "
          f"{len(a)}/{len(b)}/{len(c)}")

    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "f.json")
        json.dump(findings, open(p, "w"))
        sys.argv = ["triage.py", p, "-o", os.path.join(d, "out"),
                    "--confirmed-only", "--require-retest"]
        rc = T.main()
        produced = os.path.exists(os.path.join(d, "out", "finding_01.md"))
        ok2 = rc == 0 and produced
        results.append(ok2)
        print(f"[{'PASS' if ok2 else 'FAIL'}] CLI gates produce a report")

        bad = Path(d) / "bad"
        _make_case(bad, complete=False)
        ok3, errors3, _ = T.verify_report(bad, findings)
        ok3 = not ok3 and any("missing evidence" in e for e in errors3)
        results.append(ok3)
        print(f"[{'PASS' if ok3 else 'FAIL'}] incomplete case blocks report")

        good = Path(d) / "good"
        _make_case(good, complete=True, finding_ids=("F-GATE", "F-RETEST"))
        ok4, errors4, _ = T.verify_report(good, findings)
        ok4 = ok4 and not errors4
        results.append(ok4)
        print(f"[{'PASS' if ok4 else 'FAIL'}] complete case passes report gate")

        sys.argv = ["triage.py", p, "-o", os.path.join(d, "out_bad"),
                    "--verify-report", "--case", str(bad)]
        rc_bad = T.main()
        sys.argv = ["triage.py", p, "-o", os.path.join(d, "out_good"),
                    "--verify-report", "--case", str(good)]
        rc_good = T.main()
        ok5 = rc_bad == 2 and rc_good == 0
        results.append(ok5)
        print(f"[{'PASS' if ok5 else 'FAIL'}] CLI --verify-report gate")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
