#!/usr/bin/env python3
"""Behavioural tests for mission preflight, risk gates, stop file, and budget."""
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, ".")
import mission


SCOPE = """\
engagement: mission-test
in_scope:
  - "example.test"
max_rps: 2
"""

MISSION = """\
engagement: mission-test
authorization: "test authorization"
scope: scope.yaml
allowed_risk: [read, oob]
allowed_modules: []
stop_file: mission.stop
budget:
  max_requests: 2
  max_seconds: 60
data_handling: "synthetic only"
contacts:
  emergency: security@example.test
abort_phrase: "blue canary"
"""


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "scope.yaml").write_text(SCOPE)
        mpath = d / "mission.yaml"
        mpath.write_text(MISSION)
        m = mission.Mission.load(mpath)
        ok, reasons = m.preflight()
        check("preflight passes", ok and not reasons)
        check("scope path resolved", m.scope_path == d / "scope.yaml")
        check("risk gate allows read", m.permits_module("recon", "read")[0])
        check("risk gate denies state_change",
              not m.permits_module("fileupload", "state_change")[0])
        check("explicit extra approval",
              m.permits_module("fileupload", "state_change",
                               extra_allowed={"state_change"})[0])

        m.allowed_modules = {"recon"}
        check("module allowlist denies others",
              not m.permits_module("discovery", "read")[0])
        m.allowed_modules = None

        m.on_request()
        m.on_request()
        try:
            m.on_request()
            budget_ok = False
        except mission.BudgetExceeded:
            budget_ok = True
        check("request budget enforced", budget_ok)

        # Time budget is checked independently of request count.
        slow = mission.Mission.load(mpath)
        slow.started_at = time.monotonic() - 120
        try:
            slow.check_budget()
            time_ok = False
        except mission.BudgetExceeded:
            time_ok = True
        check("time budget enforced", time_ok)

        stop = d / "mission.stop"
        stop.write_text("operator abort")
        try:
            m.check_stop()
            stop_ok = False
        except mission.StopRequested as exc:
            stop_ok = "operator abort" in str(exc)
        check("stop file aborts", stop_ok)
        stop.unlink()
        m.check_stop()
        check("stop file removal resumes", True)

        # Missing authorization fails strict preflight.
        missing = d / "missing.yaml"
        missing.write_text(MISSION.replace('authorization: "test authorization"\n', ""))
        mm = mission.Mission.load(missing)
        ok2, reasons2 = mm.preflight()
        check("authorization required", not ok2 and any("authorization" in r for r in reasons2))

        rc1 = mission._main(["--mission", str(mpath), "--validate", "--json"])
        rc2 = mission._main(["--mission", str(mpath), "--check-module", "recon", "--json"])
        check("mission CLI", rc1 == 0 and rc2 == 0)

        # A pre-existing stop file fails preflight.
        stop.write_text("already stopped")
        ok3, reasons3 = mission.Mission.load(mpath).preflight()
        check("existing stop file fails preflight", not ok3 and reasons3)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
