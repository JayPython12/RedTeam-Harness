#!/usr/bin/env python3
"""Behavioural tests for executable reproduction evidence and gates."""
import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import case_ledger as C


def _add_required(case, hid, root):
    for role in ("observation", "reproduction", "impact"):
        path = Path(root) / f"{role}-{hid}.txt"
        path.write_text(role)
        case.evidence(hid, role, path, summary=role)


def _add_reproduce(case, hid, root, body):
    path = Path(root) / f"reproduce-{hid}.sh"
    path.write_text(body)
    return case.evidence(hid, "reproduce", path, summary="replay")


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    with tempfile.TemporaryDirectory() as d:
        case = C.Case(d).init()

        h1 = case.hypothesis("confirmed with replay")
        _add_required(case, h1, d)
        _add_reproduce(case, h1, d, "#!/bin/sh\necho reproduced\nexit 0\n")
        case.verdict(h1, "confirmed", finding="F-1")
        ok1, err1, _ = case.verify(report=True)
        ok2, err2, _ = case.verify(report=True, require_reproduce=True)
        check("reproduce artifact satisfies gate", ok1 and ok2 and not err1 and not err2)

        runs = case.reproduce(timeout=10)
        check("reproduce runs successfully",
              len(runs) == 1 and runs[0]["status"] == "ok" and
              "reproduced" in runs[0].get("stdout", ""))

        h2 = case.hypothesis("confirmed but replay fails")
        _add_required(case, h2, d)
        _add_reproduce(case, h2, d, "#!/bin/sh\necho nope\nexit 1\n")
        case.verdict(h2, "confirmed", finding="F-2")
        runs2 = case.reproduce(timeout=10)
        failed = [r for r in runs2 if r["hypothesis"] == h2]
        check("failed replay reported", failed and failed[0]["status"] == "failed")

        h3 = case.hypothesis("confirmed without replay")
        _add_required(case, h3, d)
        case.verdict(h3, "confirmed", finding="F-3")
        ok3, err3, _ = case.verify(report=True, require_reproduce=True)
        check("missing replay blocks require-reproduce",
              not ok3 and any("missing executable reproduce" in e for e in err3))

        # A non-executable, non-script artifact is not accepted by the runner.
        h4 = case.hypothesis("bad replay artifact")
        _add_required(case, h4, d)
        txt = Path(d) / "reproduce.txt"
        txt.write_text("not a script")
        case.evidence(h4, "reproduce", txt, summary="bad")
        case.verdict(h4, "confirmed", finding="F-4")
        runs4 = case.reproduce(timeout=10)
        bad = [r for r in runs4 if r["hypothesis"] == h4]
        check("non-executable replay rejected",
              bad and bad[0]["status"] == "not-executable")

        # CLI JSON includes the run result.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = C.main(["verify", d, "--report", "--require-reproduce",
                         "--reproduce", "--reproduce-timeout", "10", "--json"])
        payload = json.loads(buf.getvalue())
        check("verify --reproduce CLI", rc == 1 and "reproduce" in payload and
              any(run["status"] == "ok" for run in payload["reproduce"]))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
