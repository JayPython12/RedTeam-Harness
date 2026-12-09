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
    # A stronger proof merged into an earlier candidate must supply the title.
    upgraded = F.finalize([
        {"module": "cmd_injection", "severity": "MEDIUM", "method": "POST",
         "title": "Possible OS command injection (pipe echo)",
         "url": "http://x/exec?ip=a", "detail": "literal marker present",
         "confidence": "candidate"},
        {"module": "cmd_injection", "severity": "CRITICAL", "method": "POST",
         "title": "OS command injection (arithmetic pipe)",
         "url": "http://x/exec?ip=b", "detail": "derived output",
         "confidence": "confirmed"},
    ])
    ok4 = (len(upgraded) == 1 and upgraded[0]["severity"] == "CRITICAL"
           and "arithmetic" in upgraded[0]["title"]
           and upgraded[0]["confidence"] == "confirmed")
    print(f"[{'PASS' if ok4 else 'FAIL'}] stronger merge adopts its title")

    # A weaker confirmed item must not relabel a stronger candidate.
    kept = F.finalize([
        {"module": "injection", "severity": "CRITICAL", "method": "GET",
         "title": "SQL injection (UNION)", "url": "http://x/q?a=1",
         "confidence": "candidate"},
        {"module": "injection", "severity": "LOW", "method": "GET",
         "title": "SQL injection (error string)", "url": "http://x/q?a=2",
         "confidence": "confirmed"},
    ])
    ok5 = (len(kept) == 1 and kept[0]["title"] == "SQL injection (UNION)"
           and kept[0]["severity"] == "CRITICAL")
    print(f"[{'PASS' if ok5 else 'FAIL'}] weaker merge keeps stronger title")

    all_ok = ok and ok2 and ok3 and ok4 and ok5
    print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
