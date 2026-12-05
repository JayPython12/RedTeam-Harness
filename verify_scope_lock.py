#!/usr/bin/env python3
"""Behavioural tests for scope.lock: create, verify, amend, CLI, require_lock."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import scope as S


def _write(path, extra=""):
    path.write_text(
        "engagement: lock-test\n"
        "in_scope:\n"
        "  - '*.example.test'\n"
        "max_rps: 2\n" + extra)


def main():
    results = []

    with tempfile.TemporaryDirectory() as d:
        scope_path = Path(d) / "scope.yaml"
        _write(scope_path)

        lock_path, payload = S.create_lock(scope_path)
        ok1 = (lock_path.exists() and payload["sha256"]
               and json.loads(lock_path.read_text())["engagement"] == "lock-test")
        results.append(ok1)
        print(f"[{'PASS' if ok1 else 'FAIL'}] create lock")

        ok2, reason2 = S.verify_lock(scope_path)
        results.append(ok2)
        print(f"[{'PASS' if ok2 else 'FAIL'}] verify lock: {reason2}")

        _write(scope_path, "exclude:\n  - 'bad.example.test'\n")
        ok3, reason3 = S.verify_lock(scope_path)
        ok3 = not ok3 and "changed" in reason3
        results.append(ok3)
        print(f"[{'PASS' if ok3 else 'FAIL'}] changed scope invalidates lock")

        record = S.amend_lock(scope_path, reason="operator approved exclusion")
        ok4, reason4 = S.verify_lock(scope_path)
        log_path = Path(str(scope_path) + ".amendments.jsonl")
        ok5 = (ok4 and log_path.exists()
               and "operator approved exclusion" in log_path.read_text()
               and record["old_sha256"] != record["new_sha256"])
        results.append(ok5)
        print(f"[{'PASS' if ok5 else 'FAIL'}] amend logs reason and re-locks")

        missing = Path(d) / "missing.lock"
        try:
            S.require_lock(scope_path, missing)
            ok6 = False
        except S.ScopeViolation as exc:
            ok6 = "missing" in str(exc).lower()
        results.append(ok6)
        print(f"[{'PASS' if ok6 else 'FAIL'}] require_lock raises on missing lock")

        rc1 = S._main(["--scope", str(scope_path), "--verify-lock"])
        _write(scope_path, "exclude:\n  - 'other.example.test'\n")
        rc2 = S._main(["--scope", str(scope_path), "--verify-lock"])
        rc3 = S._main(["--scope", str(scope_path), "--lock"])
        rc4 = S._main(["--scope", str(scope_path), "--amend", "--reason", "x"])
        ok7 = rc1 == 0 and rc2 == 1 and rc3 == 0 and rc4 == 2
        results.append(ok7)
        print(f"[{'PASS' if ok7 else 'FAIL'}] CLI lock/verify/amend confirmation")

        # --check still works with the extended CLI.
        rc5 = S._main(["--scope", str(scope_path), "--check",
                       "https://app.example.test/x"])
        ok8 = rc5 == 0
        results.append(ok8)
        print(f"[{'PASS' if ok8 else 'FAIL'}] --check still works")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
