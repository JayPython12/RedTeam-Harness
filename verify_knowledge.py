#!/usr/bin/env python3
import sys
sys.path.insert(0, ".")
import findings as F

def main():
    f = F.normalize({"module": "injection", "severity": "CRITICAL",
                     "title": "SQL Injection (error-based): q",
                     "url": "http://x/s?q=1", "evidence": "SQLITE_ERROR"})
    ok = (f["class"] == "sqli" and f["cwe"] == "CWE-89"
          and "WSTG-INPV-05" in f["wstg"] and f["remediation"])
    print(f"[{'PASS' if ok else 'FAIL'}] class -> CWE/WSTG/remediation")
    f2 = F.normalize({"module": "authz", "severity": "CRITICAL",
                      "title": "Cross-account access (BOLA): GET /api/x",
                      "url": "http://x/api/x", "evidence": "{}"})
    ok2 = f2["cwe"] == "CWE-639" and "WSTG-ATHZ-01" in f2["wstg"]
    print(f"[{'PASS' if ok2 else 'FAIL'}] access-control mapping")
    print("\nRESULT:", "ALL PASS" if ok and ok2 else "FAILURES")
    return 0 if ok and ok2 else 1

if __name__ == "__main__":
    sys.exit(main())
