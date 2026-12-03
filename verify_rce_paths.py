#!/usr/bin/env python3
"""Behavioural test for the RCE escalation report."""
import sys

sys.path.insert(0, ".")
import rce_paths


def main():
    findings = [
        {"id": "F1", "module": "cmd_injection", "class": "command-injection",
         "title": "OS command injection", "severity": "CRITICAL"},
        {"id": "F2", "module": "fileupload", "class": "file-upload",
         "title": "Web shell executed", "severity": "CRITICAL"},
        {"id": "F3", "module": "sqli_extract", "class": "sqli",
         "title": "SQLi data extraction", "severity": "CRITICAL"},
        {"id": "F4", "module": "ssrf", "class": "ssrf",
         "title": "SSRF metadata", "severity": "CRITICAL"},
        {"id": "F5", "module": "injection", "class": "injection",
         "title": "XXE LFI", "severity": "CRITICAL"},
        {"id": "F6", "module": "injection", "class": "injection",
         "title": "SSTI (Jinja2): q", "severity": "CRITICAL"},
        {"id": "F7", "module": "deser", "class": "deserialization",
         "title": "Pickle deserialization", "severity": "CRITICAL"},
        {"id": "F8", "module": "dep_confusion", "class": "dependency-confusion",
         "title": "Dependency confusion: unregistered package", "severity": "HIGH"},
        {"id": "F9", "module": "injection", "class": "path-traversal",
         "title": "LFI /etc/passwd", "severity": "HIGH"},
    ]
    rows = {r["key"]: r for r in rce_paths.coverage(findings)}
    keys = ["command-injection", "file-upload", "sqli", "path-traversal",
            "ssrf", "xxe", "deserialization", "ssti", "dependency-confusion"]
    ok1 = all(rows[k]["observed"] for k in keys)
    print(f"[{'PASS' if ok1 else 'FAIL'}] all 9 RCE classes detected")

    section = rce_paths.render_report_section(findings)
    ok2 = ("## RCE Escalation Paths" in section
           and "Command injection" in section
           and "Dependency confusion" in section
           and "Prerequisites for observed chains" in section)
    print(f"[{'PASS' if ok2 else 'FAIL'}] report renders observed chains")

    empty = rce_paths.render_report_section([])
    ok3 = "No RCE-relevant primitive was observed." in empty
    print(f"[{'PASS' if ok3 else 'FAIL'}] empty report is explicit")

    ok = all([ok1, ok2, ok3])
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
