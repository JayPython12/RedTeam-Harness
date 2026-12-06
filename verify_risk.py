#!/usr/bin/env python3
"""Behavioural tests for risk classification and mission permission checks."""
import json
import sys
from types import SimpleNamespace

sys.path.insert(0, ".")
import risk


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    check("read-only recon", risk.risk_for_module("recon") == "read")
    check("oob ssrf", risk.risk_for_module("ssrf") == "oob")
    check("credential auth", risk.risk_for_module("auth") == "credential")
    check("financial defi", risk.risk_for_module("defi") == "financial")
    check("destructive rce", risk.risk_for_module("cmd_injection") == "destructive")
    check("unknown is state_change", risk.risk_for_module("brand-new") == "state_change")

    check("fileupload read without config",
          risk.risk_for_module("fileupload", SimpleNamespace(upload=None)) == "read")
    check("fileupload escalated with config",
          risk.risk_for_module("fileupload", SimpleNamespace(upload="upload.json"))
          == "state_change")
    check("authz escalated with config",
          risk.risk_for_module("authz", SimpleNamespace(authz="authz.json"))
          == "state_change")
    check("race_engine escalated with config",
          risk.risk_for_module("race_engine", SimpleNamespace(race="race.json"))
          == "state_change")

    check("normalize many", risk.normalize_many("read,oob") == {"read", "oob"})
    check("risk order", risk.RISK_ORDER.index("destructive") >
          risk.RISK_ORDER.index("state_change"))
    check("permits exact set", risk.permits("read", ["read", "oob"]) and
          not risk.permits("financial", ["read", "oob"]))

    rc = risk._main(["--module", "recon,defi", "--json"])
    check("risk CLI", rc == 0)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
