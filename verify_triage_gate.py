#!/usr/bin/env python3
import json, os, sys, tempfile
sys.path.insert(0, ".")
import triage as T

def main():
    findings = [
        {"severity": "HIGH", "title": "Scanner hit", "module": "nuclei",
         "url": "http://x/a", "confidence": "candidate"},
        {"severity": "CRITICAL", "title": "Confirmed BOLA", "module": "authz",
         "url": "http://x/b", "confidence": "confirmed"},
        {"severity": "HIGH", "title": "Retested", "module": "authz",
         "url": "http://x/c", "confidence": "confirmed",
         "retest": {"status": "confirmed"}},
    ]
    a = T.select(findings, confirmed_only=True)
    b = T.select(findings, require_retest=True)
    c = T.select(findings, confirmed_only=True, require_retest=True)
    ok = (len(a) == 2 and len(b) == 1 and len(c) == 1
          and b[0]["title"] == "Retested")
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
        print(f"[{'PASS' if ok2 else 'FAIL'}] CLI gates produce a report")

    print("\nRESULT:", "ALL PASS" if ok and ok2 else "FAILURES")
    return 0 if ok and ok2 else 1

if __name__ == "__main__":
    sys.exit(main())
