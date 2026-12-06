#!/usr/bin/env python3
"""Behavioural tests for the typed tool registry and capability tiers."""
import json
import sys
from types import SimpleNamespace

sys.path.insert(0, ".")
import harness
import tools


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    registry = tools.Registry.load()
    missing, unknown = registry.validate(known=harness.MODULES)
    check("registry covers harness modules", not missing and not unknown)
    check("registry count", len(registry.tools) == len(harness.MODULES))

    recon = registry.get("recon")
    check("recon metadata",
          recon and recon["risk"] == "read" and recon["requires_scope"] and
          recon["maturity"] == "stable")
    check("dangerous tier", registry.get("defi")["tier"] == "dangerous" and
          registry.get("cmd_injection")["tier"] == "dangerous")
    check("registry risk defi", registry.risk_for("defi") == "financial")
    check("registry risk fileupload read",
          registry.risk_for("fileupload", SimpleNamespace(upload=None)) == "read")
    check("registry risk fileupload config",
          registry.risk_for("fileupload", SimpleNamespace(upload="upload.json"))
          == "state_change")

    try:
        registry.risk_for("not-a-tool")
        unknown_denied = False
    except tools.ToolError:
        unknown_denied = True
    check("unknown tool denied", unknown_denied)

    missing2, _ = registry.validate(["not-a-tool"], known=harness.MODULES)
    check("missing requested tool detected", missing2 == ["not-a-tool"])

    summary = registry.summary()
    check("summary count/hash", summary["tools"] == len(harness.MODULES) and
          len(summary["hash"]) == 64)

    rc1 = tools._main(["--validate", "--json"])
    rc2 = tools._main(["--tool", "recon", "--json"])
    check("tools CLI", rc1 == 0 and rc2 == 0)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
