#!/usr/bin/env python3
"""Behavioural tests for cve_correlate.py (KEV/EPSS, confidence, staleness)."""
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, ".")
import cve_correlate as C  # noqa: E402

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)

KEV = {
    "source": "cisa-kev-test",
    "generatedAt": "2026-12-01T00:00:00Z",
    "records": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache",
         "product": "Log4j", "vulnerabilityName": "Log4Shell",
         "dateAdded": "2021-12-10", "shortDescription": "JNDI RCE"},
        {"cveID": "CVE-2022-22965", "vendorProject": "VMware",
         "product": "Spring Framework", "vulnerabilityName": "Spring4Shell"},
        {"cveID": "CVE-2021-41773", "vendorProject": "Apache",
         "product": "HTTP Server", "vulnerabilityName": "Path traversal"},
    ],
}

EPSS = {
    "generatedAt": "2026-12-05T00:00:00Z",
    "records": [
        {"cve": "CVE-2021-44228", "epss": 0.97, "percentile": 0.99},
        {"cve": "CVE-2022-22965", "epss": 0.91, "percentile": 0.97},
    ],
}


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    exact = C.correlate([{"name": "Apache HTTP Server", "version": "2.4.49"}],
                        KEV, EPSS, now=NOW)
    match = exact["results"][0] if exact["results"] else {}
    check("exact product match 0.95",
          match.get("cve") == "CVE-2021-41773" and
          match.get("confidence") == 0.95)
    check("version preserved but not evaluated",
          match.get("technologyVersion") == "2.4.49" and
          match.get("versionStatus") == "not-evaluated")
    check("always unverified-candidate",
          exact.get("verificationStatus") == "unverified-candidate" and
          match.get("verificationStatus") == "unverified-candidate")

    subset = C.correlate([{"name": "Apache HTTP Server 2.4"}], KEV, now=NOW)
    check("multi-token subset 0.80",
          subset["results"] and subset["results"][0]["confidence"] == 0.80)

    alias = C.correlate([{"name": "httpd"}], KEV, now=NOW)
    check("alias 0.75",
          alias["results"] and alias["results"][0]["confidence"] == 0.75)

    broad = C.correlate([{"name": "Apache"}], KEV, now=NOW)
    check("broad single token 0.45",
          broad["results"] and broad["results"][0]["confidence"] == 0.45)

    deduped = C.correlate([{"name": "Log4j"}, {"name": "Apache Log4j"}],
                          KEV, now=NOW)
    log4j = [item for item in deduped["results"]
             if item["cve"] == "CVE-2021-44228"]
    check("duplicate CVE collapsed to highest confidence",
          len(log4j) == 1 and log4j[0]["confidence"] == 0.95)

    epss_join = C.correlate([{"name": "Apache Log4j"}], KEV, EPSS, now=NOW)
    joined = next(item for item in epss_join["results"]
                  if item["cve"] == "CVE-2021-44228")
    check("EPSS joined by CVE",
          joined["epss"] == {"epss": 0.97, "percentile": 0.99})

    stale_kev = dict(KEV, generatedAt="2026-01-01T00:00:00Z")
    stale = C.correlate([{"name": "Apache Log4j"}], stale_kev, now=NOW)
    check("stale feed caps confidence at 0.50",
          stale["results"] and stale["results"][0]["confidence"] == 0.50 and
          any("stale" in warning.lower() for warning in stale["warnings"]))

    empty = C.correlate([{"name": "Apache"}], {"records": []}, now=NOW)
    check("empty feed",
          empty["status"] == "empty-feed" and empty["count"] == 0)

    try:
        C.correlate([{"name": "x"}],
                    {"records": [{"cveID": "CVE-not-a-cve"}]}, now=NOW)
        invalid = False
    except ValueError:
        invalid = True
    check("invalid CVE rejected", invalid)

    ordered = C.correlate([{"name": "Apache"},
                           {"name": "Apache Log4j"}], KEV, now=NOW)
    scores = [item["confidence"] for item in ordered["results"]]
    check("deterministic confidence ordering", scores == sorted(scores, reverse=True))

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        tech = d / "tech.json"
        kev = d / "kev.json"
        tech.write_text(json.dumps([{"name": "Apache Log4j"}]))
        kev.write_text(json.dumps(KEV))
        out = d / "out.json"
        proc = subprocess.run(
            [sys.executable, "cve_correlate.py", "--technologies", str(tech),
             "--kev", str(kev), "-o", str(out)],
            capture_output=True, text=True, timeout=60)
        check("CLI writes correlation",
              proc.returncode == 0 and out.is_file() and
              json.loads(out.read_text())["count"] >= 1)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
