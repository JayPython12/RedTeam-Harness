#!/usr/bin/env python3
"""Behavioural tests for findings.py (fingerprint, normalize, dedupe)."""
import sys

sys.path.insert(0, ".")
import findings as F  # noqa: E402


def main():
    sqli_a = {"module": "injection", "severity": "CRITICAL",
              "title": "SQL Injection (error-based): q",
              "url": "http://x/rest/products/search?q=%27",
              "evidence": "SQLITE_ERROR: no such column"}
    sqli_b = {"module": "injection", "severity": "CRITICAL",
              "title": "SQL Injection (error-based): q",
              "url": "http://x/rest/products/search?q=1%27",
              "evidence": "SQLITE_ERROR: incomplete input"}
    sqli_c = {"module": "injection", "severity": "CRITICAL",
              "title": "SQL Injection (error-based): id",
              "url": "http://x/api/items?id=1",
              "evidence": "SQLITE_ERROR"}
    bola = {"module": "authz", "severity": "CRITICAL",
            "title": "Cross-account access (BOLA): GET /api/Users",
            "url": "http://x/api/Users", "evidence": '{"email":"admin@x"}'}

    a, b, c = F.normalize(sqli_a), F.normalize(sqli_b), F.normalize(sqli_c)
    checks = [
        a["fingerprint"] == b["fingerprint"],
        a["fingerprint"] != c["fingerprint"],
        a["class"] == "sqli" and a["method"] == "GET" and a["param"] == "q",
        a["confidence"] == "confirmed",
        a["id"].startswith("F-") and len(a["id"]) == 10,
        F.normalize(bola)["class"] == "access-control",
        F.normalize(bola)["path"] == "/api/Users",
        F.normalize(bola)["confidence"] == "confirmed",
    ]
    ok = all(checks)
    print(f"[{'PASS' if ok else 'FAIL'}] normalize/fingerprint: {checks}")

    merged = F.finalize([sqli_a, sqli_b, sqli_c, bola])
    ok2 = (len(merged) == 3
           and sum(1 for f in merged if f["class"] == "sqli") == 2
           and any("no such column" in f.get("evidence", "") and
                   "incomplete input" in f.get("evidence", "")
                   for f in merged))
    print(f"[{'PASS' if ok2 else 'FAIL'}] dedupe merges payload variants: "
          f"{len(merged)} findings")

    # Discovery must not duplicate a real finding on the same endpoint.
    deduped = F.finalize([
        {"module": "path_probe", "severity": "INFO",
         "title": "Reachable API path: /metrics",
         "url": "http://x/metrics", "evidence": "200"},
        {"module": "credential_exposure", "severity": "MEDIUM",
         "title": "Prometheus metrics exposed", "url": "http://x/metrics",
         "evidence": "metrics"},
    ])
    ok3 = len(deduped) == 1 and deduped[0]["module"] == "credential_exposure"
    print(f"[{'PASS' if ok3 else 'FAIL'}] discovery duplicate suppression: "
          f"{len(deduped)} finding")
    print("\nRESULT:", "ALL PASS" if ok and ok2 and ok3 else "FAILURES")
    return 0 if ok and ok2 and ok3 else 1


if __name__ == "__main__":
    sys.exit(main())
