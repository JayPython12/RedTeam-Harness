#!/usr/bin/env python3
"""Behavioural tests for provenance classification and finding integration."""
import sys

sys.path.insert(0, ".")
import findings
import provenance


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    check("tool-backed harness probe",
          provenance.classify({"module": "sqli", "url": "https://t/x"}) == "tool")
    check("imported scanner output",
          provenance.classify({"module": "nuclei"}) == "import" and
          provenance.classify({"source": "bbot", "url": "https://t/x"}) == "import")
    check("model-asserted",
          provenance.classify({"source": "model", "evidence": "text"}) == "model")
    check("no evidence",
          provenance.classify({"module": "custom"}) == "none")
    check("explicit provenance wins",
          provenance.classify({"provenance": "import", "url": "https://t/x"}) ==
          "import")
    check("strongest wins when merging",
          provenance.strongest("import", "tool") == "tool")
    check("labels are human readable",
          "tool-backed" in provenance.label({"url": "https://t/x"}))

    normalized = findings.normalize({
        "module": "nuclei", "severity": "HIGH",
        "title": "template finding", "url": "https://t/x"})
    check("findings.normalize records provenance",
          normalized["provenance"] == "import")

    merged = findings.finalize([
        {"module": "nuclei", "severity": "HIGH", "title": "SQL injection error",
         "url": "https://t/x", "param": "q"},
        {"module": "sqli", "severity": "HIGH", "title": "SQL injection error",
         "url": "https://t/x", "param": "q", "evidence": "SQLSTATE",
         "confidence": "confirmed"},
    ])
    check("merge prefers tool provenance",
          len(merged) == 1 and merged[0]["provenance"] == "tool")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
