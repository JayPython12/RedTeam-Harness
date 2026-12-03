#!/usr/bin/env python3
"""Behavioural test for threat_model.py."""
import json
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, ".")
import threat_model


def main():
    scope = SimpleNamespace(
        engagement="acme-api",
        in_scope=["api.acme.test", "*.acme.test"],
        assessment={"type": "client assessment", "client": "ACME"})
    modules = ["authz", "objects", "ssrf", "dep_confusion", "ai", "upload_xss"]
    findings = [{"class": "access-control"}, {"class": "ssrf"},
                {"class": "xss"}]
    model = threat_model.build(scope, ["https://api.acme.test"], modules, findings)
    profiles = set(model["attacker_profiles"])
    ok1 = ("Unauthenticated internet attacker" in profiles
           and "Cross-tenant / cross-account user" in profiles
           and "Supply-chain attacker (package registry)" in profiles
           and "AI tenant user / prompt-injection attacker" in profiles)
    print(f"[{'PASS' if ok1 else 'FAIL'}] attacker profiles")

    boundaries = " | ".join(model["trust_boundaries"])
    ok2 = ("Tenant -> tenant" in boundaries
           and "Build pipeline -> public package registry" in boundaries
           and "Upload storage -> web execution context" in boundaries)
    print(f"[{'PASS' if ok2 else 'FAIL'}] trust boundaries")

    ok3 = all(level in {r["level"] for r in model["severity_calibration"]}
              for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    print(f"[{'PASS' if ok3 else 'FAIL'}] severity calibration")

    section = threat_model.render_section(model)
    ok4 = ("## Threat Model" in section and "Severity calibration" in section
           and "api.acme.test" in section)
    print(f"[{'PASS' if ok4 else 'FAIL'}] report section")

    with tempfile.TemporaryDirectory() as d:
        path = threat_model.save(model, d)
        data = json.load(open(path))
        ok5 = data["attack_surface"]["targets"] == ["https://api.acme.test"]
        print(f"[{'PASS' if ok5 else 'FAIL'}] JSON artifact")

    ok = all([ok1, ok2, ok3, ok4, ok5])
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
