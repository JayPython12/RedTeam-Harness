#!/usr/bin/env python3
"""Behavioural tests for exposure.py (weights, coverage floor, confidence)."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import exposure as E  # noqa: E402


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    full = E.score({
        "internet_exposure": 1.0,
        "exploitable_evidence": {"value": 0.8, "confidence": 1.0},
        "credential_exposure": 0.5,
        "business_criticality": 0.4,
    })
    check("all inputs scored",
          full["status"] == "scored" and full["coverage"] == 1.0)
    check("weighted value",
          abs(full["normalized"] - 0.725) < 1e-6 and full["score"] == 72)
    check("confidence is weighted confidence x coverage",
          abs(full["confidence"] - 1.0) < 1e-6)

    floor = E.score({"business_criticality": 1.0})
    check("below 50% known weight refuses to score",
          floor["status"] == "insufficient-data" and floor["score"] is None)
    check("missing evidence is named, not treated as safe",
          "internet_exposure" in floor["missing"] and
          "not safety" in floor["reason"])

    partial = E.score({"internet_exposure": 0.1,
                       "exploitable_evidence": 0.1})
    check("partial inputs renormalize across known weight",
          partial["status"] == "scored" and
          abs(partial["normalized"] - 0.1) < 1e-6 and
          abs(partial["coverage"] - 0.6) < 1e-6)
    check("partial confidence is scaled by coverage",
          abs(partial["confidence"] - 0.6) < 1e-6)

    signals = E.signals_from_findings(
        [{"class": "sqli", "module": "sqli", "severity": "CRITICAL",
          "confidence": "confirmed"}],
        internet_exposure=1.0, business_criticality=0.5)
    check("findings derive exploitable evidence",
          signals["exploitable_evidence"]["value"] == 1.0)
    check("unknown credential signal stays unknown",
          "credential_exposure" not in signals)
    check("findings-only context scores above the floor",
          E.score(signals)["status"] == "scored")

    section = E.render_report_section(floor)
    check("report explains why it did not score",
          "Not scored" in section and "Missing inputs" in section)

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        findings = d / "findigs.json"
        findings.write_text(json.dumps([
            {"class": "sqli", "module": "sqli", "severity": "HIGH",
             "confidence": "confirmed"}]))
        context = d / "context.json"
        context.write_text(json.dumps({"internet_exposure": 1.0,
                                       "business_criticality": 0.5}))
        out = d / "exposure.json"
        proc = subprocess.run(
            [sys.executable, "exposure.py", "--findings", str(findings),
             "--context", str(context), "-o", str(out)],
            capture_output=True, text=True, timeout=60)
        check("CLI writes exposure",
              proc.returncode == 0 and out.is_file() and
              json.loads(out.read_text())["status"] == "scored")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
