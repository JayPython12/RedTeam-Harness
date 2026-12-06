#!/usr/bin/env python3
"""Behavioural tests for audit-chain and mission/scope report gating."""
import hashlib
import json
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, ".")
import audit
import harness


class Handler(BaseHTTPRequestHandler):
    def _send(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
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
        scope = d / "scope.yaml"
        scope.write_text(
            "engagement: audit-report\n"
            f"in_scope:\n  - '127.0.0.1'\n"
            "max_rps: 20\n"
            "allow_private: false\n")
        mission = d / "mission.yaml"
        mission.write_text(
            "engagement: audit-report\n"
            "authorization: 'unit-test'\n"
            "scope: scope.yaml\n"
            "allowed_risk: [read]\n"
            "allowed_modules: [cors]\n"
            "stop_file: mission.stop\n"
            "budget:\n  max_requests: 200\n  max_seconds: 60\n")
        out = d / "out"
        cmd = [sys.executable, "harness.py", "-t", base,
               "--mission", str(mission), "--modules", "cors",
               "--audit", str(out / "audit.jsonl"), "--module-timeout", "30",
               "-o", str(out), "--no-redact"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        check("harness with audit succeeds", p.returncode == 0)
        if p.returncode != 0:
            print((p.stdout or p.stderr)[-1200:])
        reports = sorted((out / "reports").glob("report_*.md")) if out.exists() else []
        text = reports[-1].read_text() if reports else ""
        check("report contains audit provenance",
              "## Audit" in text and "**Chain:** PASS" in text and
              "**Mission hash:**" in text and "**Scope hash:**" in text)

        # Direct chain verification + tamper.
        log = d / "direct.jsonl"
        audit.configure(log, run_id="direct")
        audit.record("step", tool="test", status="ok")
        ok, errors, info = harness.verify_run_integrity(log, None, None, None, None)
        check("valid audit passes", ok and info and info["chain_ok"])

        lines = log.read_text().splitlines()
        event = json.loads(lines[0])
        event["status"] = "tampered"
        log.write_text(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
        ok2, errors2, _ = harness.verify_run_integrity(log, None, None, None, None)
        check("tampered audit blocks report", not ok2 and
              any("audit chain failed" in e for e in errors2))

        # Scope hash mismatch blocks the report even without an audit log.
        sc = d / "scope2.yaml"
        sc.write_text("engagement: x\nin_scope:\n  - '127.0.0.1'\n")
        start = hashlib.sha256(sc.read_bytes()).hexdigest()
        sc.write_text("engagement: x\nin_scope:\n  - '127.0.0.1'\n  - 'other.test'\n")
        ok3, errors3, _ = harness.verify_run_integrity(
            None, None, None, sc, start)
        check("scope change blocks report", not ok3 and
              any("scope file changed" in e for e in errors3))

    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
