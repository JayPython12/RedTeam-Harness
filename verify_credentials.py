#!/usr/bin/env python3
"""Behavioural tests for the non-secret credential lifecycle ledger."""
import json
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import credentials


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "credentials.json"
        credentials.configure(path)
        a = credentials.record(
            "tok-1", platform="example", kind="api_token", label="testing",
            permissions=["read"], expires_at="2030-01-01T00:00:00Z",
            notes="created for test token=supersecret",
            details={"client_secret": "supersecret", "scope": "read"})
        b = credentials.record(
            "tok-2", platform="other", kind="api_token",
            permissions="manage,transact", expires_at="2031-01-01T00:00:00Z")
        check("record active", credentials.summary()["active"] == 2)
        check("entry fields", a["id"] == "tok-1" and b["id"] == "tok-2")
        check("permissions parsed", b["permissions"] == ["manage", "transact"])
        raw = path.read_text()
        check("secret detail dropped", "supersecret" not in raw)
        check("notes redacted", "supersecret" not in (a.get("notes") or ""))
        check("non-secret detail retained", (a.get("details") or {}).get("scope") == "read")
        check("file mode 0600", stat.S_IMODE(path.stat().st_mode) == 0o600)

        credentials.revoke("tok-1", note="rotated")
        s = credentials.summary()
        check("revoke status", s["active"] == 1 and s["revoked"] == 1)
        check("live excludes revoked", [r["id"] for r in credentials.live()] == ["tok-2"])

        # Reload from disk.
        credentials.reset()
        credentials.configure(path)
        check("reload persistence", len(credentials.entries()) == 2)
        check("summary_file", credentials.summary_file(path)["revoked"] == 1)

        rc1 = credentials._main(["--path", str(path), "--list", "--json"])
        check("credentials CLI list", rc1 == 0)
        rc2 = credentials._main(["--path", str(path), "--require-revoked", "--json"])
        check("require-revoked gate", rc2 == 1)
        credentials.revoke("tok-2")
        rc3 = credentials._main(["--path", str(path), "--require-revoked", "--json"])
        check("all revoked gate", rc3 == 0)

        # Expired credentials do not count as live.
        credentials.record("tok-3", platform="old",
                           expires_at="2020-01-01T00:00:00Z")
        check("expired not live", credentials.summary()["expired"] == 1 and
              [r["id"] for r in credentials.live()] == [])

        text = credentials.render_report_section()
        check("report section", "tok-1" in text and "Credentials:" in text)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
