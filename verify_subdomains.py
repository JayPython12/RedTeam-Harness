#!/usr/bin/env python3
"""Behavioural tests for active subdomain discovery (no real DNS)."""
import json
import socket
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import modules.subdomains as S


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def main():
    original = socket.getaddrinfo
    results = []
    try:
        def fake(host, port, *args, **kwargs):
            known = {
                "example.com": "192.0.2.10",
                "www.example.com": "192.0.2.11",
                "admin.example.com": "192.0.2.12",
            }
            if host in known:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                         (known[host], 0))]
            raise socket.gaierror("not found")

        socket.getaddrinfo = fake
        with tempfile.TemporaryDirectory() as tmp:
            S.FINDINGS.clear()
            S._SEEN.clear()
            findings = S.run(
                ["example.com"],
                subdomains_config={"domains": ["example.com"],
                            "extra_labels": ["www", "admin", "missing"],
                            "output_dir": tmp, "threads": 2})
            data = json.loads(
                (Path(tmp) / "subdomains_active_example.com.json").read_text())
            results.append(check("apex + known labels resolve",
                                 data["resolved"].get("example.com") ==
                                 ["192.0.2.10"] and
                                 data["resolved"].get("www.example.com") ==
                                 ["192.0.2.11"] and
                                 "admin.example.com" in data["resolved"]))
            results.append(check("missing label is absent",
                                 "missing.example.com" not in data["resolved"]))
            results.append(check("interesting label produces an INFO finding",
                                 any(f["title"] == "Interesting subdomain resolves"
                                     and f["url"] == "admin.example.com"
                                     for f in findings)))
            results.append(check("inventory finding written",
                                 any(f["title"] == "Active subdomain inventory"
                                     for f in findings)))

        def wildcard(host, port, *args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("192.0.2.99", 0))]

        socket.getaddrinfo = wildcard
        with tempfile.TemporaryDirectory() as tmp:
            S.FINDINGS.clear()
            S._SEEN.clear()
            findings = S.run(
                ["example.com"],
                subdomains_config={"domains": ["example.com"],
                            "extra_labels": ["www"], "output_dir": tmp})
            results.append(check("wildcard is detected",
                                 any(f["title"] == "DNS wildcard detected"
                                     for f in findings)))
    finally:
        socket.getaddrinfo = original

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
