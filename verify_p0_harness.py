#!/usr/bin/env python3
"""End-to-end tests for mission, audit, risk gate, and egress integration."""
import json
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, ".")
import audit


class Handler(BaseHTTPRequestHandler):
    def _send(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_OPTIONS = _send

    def log_message(self, *args):
        pass


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    import threading
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "scope.yaml").write_text(
            "engagement: p0-test\n"
            "in_scope:\n"
            f"  - '127.0.0.1'\n"
            "max_rps: 20\n"
            "allow_private: false\n")
        mission = d / "mission.yaml"
        mission.write_text(
            "engagement: p0-test\n"
            "authorization: 'unit-test'\n"
            "scope: scope.yaml\n"
            "allowed_risk: [read, oob]\n"
            "allowed_modules: [cors]\n"
            "stop_file: mission.stop\n"
            "budget:\n"
            "  max_requests: 200\n"
            "  max_seconds: 60\n")
        out = d / "out"
        audit_path = d / "audit.jsonl"
        cmd = [sys.executable, "harness.py", "-t", base,
               "--mission", str(mission), "--modules", "cors",
               "--audit", str(audit_path), "--module-timeout", "30",
               "-o", str(out), "--no-redact"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        ok = p.returncode == 0 and audit_path.exists()
        check("harness mission run", ok)
        if p.returncode != 0:
            print((p.stdout or p.stderr)[-1200:])
        ok2, reason, count = audit.verify(audit_path)
        check("audit chain verifies", ok2 and count >= 5)
        events = [json.loads(line) for line in audit_path.read_text().splitlines() if line.strip()]
        actions = [e["action"] for e in events]
        check("audit lifecycle events",
              "run_start" in actions and "mission_start" in actions and
              "module_start" in actions and "module_end" in actions and
              "run_end" in actions)
        end = next((e for e in events if e["action"] == "run_end"), {})
        check("mission request budget counted",
              (end.get("metadata") or {}).get("mission_requests", 0) > 0)

        # Risk gate: a financial module is refused before any traffic.
        risk_mission = d / "risk-mission.yaml"
        risk_mission.write_text(
            "engagement: p0-test\n"
            "authorization: 'unit-test'\n"
            "scope: scope.yaml\n"
            "allowed_risk: [read]\n"
            "allowed_modules: []\n"
            "stop_file: risk.stop\n")
        risk_audit = d / "risk-audit.jsonl"
        p2 = subprocess.run(
            [sys.executable, "harness.py", "-t", base,
             "--mission", str(risk_mission), "--modules", "defi",
             "--audit", str(risk_audit), "-o", str(d / "risk-out")],
            capture_output=True, text=True, timeout=60)
        check("financial risk denied", p2.returncode == 2 and
              "requires risk" in (p2.stdout + p2.stderr))
        events2 = [json.loads(line) for line in risk_audit.read_text().splitlines()
                   if line.strip()] if risk_audit.exists() else []
        check("risk denial audited",
              any(e["action"] == "risk_denied" for e in events2))

        # A pre-existing stop file blocks preflight.
        (d / "mission.stop").write_text("stop")
        p3 = subprocess.run(
            [sys.executable, "harness.py", "-t", base,
             "--mission", str(mission), "--modules", "cors",
             "-o", str(d / "stop-out")],
            capture_output=True, text=True, timeout=60)
        check("stop file blocks preflight", p3.returncode == 2 and
              "stop file" in (p3.stdout + p3.stderr))

    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
