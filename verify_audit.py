#!/usr/bin/env python3
"""Behavioural tests for the append-only, hash-chained audit log."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import audit


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "audit.jsonl"
        audit.configure(path, run_id="test-run")
        e1 = audit.record("module_start", tool="recon", target="https://example.test/?token=supersecret",
                          method="GET", risk="read", status="started",
                          params={"token": "supersecret", "path": "/"},
                          metadata={"note": "ok", "password": "hunter2"})
        e2 = audit.record("module_end", tool="recon", risk="read", status="ok",
                          duration_ms=12, result={"findings": 0})
        ok, reason, count = audit.verify(path)
        check("hash chain verifies", ok and count == 2)
        check("event ids/seq", e1["seq"] == 0 and e2["seq"] == 1 and
              e1["prev_hash"] == "0" * 64 and e2["prev_hash"] == e1["hash"])
        raw = path.read_text()
        check("secret not stored in params", "supersecret" not in raw)
        check("secret not stored in metadata", "hunter2" not in raw)
        check("redacted target query", "supersecret" not in e1["target"])
        check("params hashed", bool(e1["params_hash"]) and e1["params_hash"] != "")

        s = audit.summary(path)
        check("summary counts", s["events"] == 2 and s["actions"]["module_start"] == 1)

        # Append after reopening: the chain continues rather than restarting.
        audit.configure(path, run_id="test-run")
        e3 = audit.record("run_end", tool="harness", status="ok")
        ok2, _, count2 = audit.verify(path)
        check("append continues chain", ok2 and count2 == 3 and e3["seq"] == 2)

        # Tamper with a middle record and prove verification fails.
        lines = path.read_text().splitlines()
        obj = json.loads(lines[1])
        obj["status"] = "tampered"
        lines[1] = json.dumps(obj, sort_keys=True, separators=(",", ":"))
        bad = Path(d) / "bad.jsonl"
        bad.write_text("\n".join(lines) + "\n")
        ok3, _, _ = audit.verify(bad)
        check("tamper detected", not ok3)

        rc = audit._main(["--path", str(path), "--verify", "--summary", "--json"])
        check("audit CLI", rc == 0)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
