#!/usr/bin/env python3
"""End-to-end harness test: CLI dispatch -> module -> finding -> report.

Starts a mock that accepts a cross-account action, runs harness.py through the
real CLI, and asserts the report (JSON + Markdown) is produced and contains the
finding.
"""
import json
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

A = "0x" + "a" * 40
B = "0x" + "b" * 40
AGENT = "0x" + "1" * 40


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        body = json.dumps({"code": "0", "msg": "", "data": {}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    cfg = {
        "endpoint": f"http://127.0.0.1:{port}/v1/orders",
        "method": "POST",
        "allow_state_change": True,
        "owned_addresses": [B],
        "success_http": [200],
        "success_codes": ["0"],
        "actions": [{
            "label": "e2e cross-account",
            "expect": "reject",
            "body": {"signer_address": AGENT, "target_address": B,
                     "symbol_id": 1},
        }],
    }

    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / "cfg.json"
        cfg_path.write_text(json.dumps(cfg))
        outcomes_path = Path(tmp) / "outcomes.json"
        outcomes_path.write_text(json.dumps({"outcomes": [{
            "surface": "GET /v1/orders/1",
            "risk_area": "BOLA read",
            "outcome": "ruled_out",
            "evidence": "tester received 403 on the owner object",
        }]}))
        pb_path = Path(tmp) / "e2e.yaml"
        pb_path.write_text(
            "name: e2e\n"
            "phases:\n"
            "  - name: Agent binding\n"
            "    modules: [agent_binding]\n")
        context_path = Path(tmp) / "context.json"
        context_path.write_text(json.dumps({
            "internet_exposure": 1.0, "business_criticality": 0.5,
            "credentials": 1}))
        tech_path = Path(tmp) / "technologies.json"
        tech_path.write_text(json.dumps([{
            "name": "Apache Log4j", "version": "2.14.1"}]))
        kev_path = Path(tmp) / "kev.json"
        kev_path.write_text(json.dumps({
            "source": "test-kev", "generatedAt": "2026-12-01T00:00:00Z",
            "records": [{
                "cveID": "CVE-2021-44228", "vendorProject": "Apache",
                "product": "Log4j", "vulnerabilityName": "Log4Shell"}]}))
        routes_path = Path(tmp) / "routes.json"
        routes_path.write_text(json.dumps({
            "target": f"http://127.0.0.1:{port}",
            "routes": [{"method": "GET", "path": "/v1/orders/999"}]}))

        proc = subprocess.run(
            [sys.executable, "harness.py",
             "-t", f"http://127.0.0.1:{port}",
             "--unscoped",
             "--playbook", str(pb_path),
             "--outcomes", str(outcomes_path),
             "--agent-payload", str(cfg_path),
             "--exposure-context", str(context_path),
             "--technologies", str(tech_path),
             "--kev-feed", str(kev_path),
             "--routes", str(routes_path),
             "--module-timeout", "15",
             "-o", tmp],
            capture_output=True, text=True, timeout=120, cwd=".")

        out = (proc.stdout or "") + (proc.stderr or "")
        reports = Path(tmp) / "reports"
        md = list(reports.glob("report_*.md")) if reports.exists() else []
        js = list(reports.glob("findings_*.json")) if reports.exists() else []

        checks = {
            "exit 0": proc.returncode == 0,
            "SCAN COMPLETE": "SCAN COMPLETE" in out,
            "CRITICAL reported": "CRITICAL" in out,
            "markdown report": len(md) == 1,
            "json report": len(js) == 1,
        }
        finding_ok = False
        methodology_ok = False
        if js:
            try:
                data = json.loads(js[0].read_text())
                finding_ok = any(f.get("module") == "agent_binding"
                                 for f in data)
                methodology_ok = any(isinstance(f.get("api_top10"), list)
                                     for f in data)
            except Exception:
                finding_ok = False
        checks["json contains finding"] = finding_ok
        checks["json methodology metadata"] = methodology_ok
        checks["playbook printed"] = "[PLAYBOOK] e2e" in out
        checks["report methodology section"] = any(
            "## Methodology Coverage" in p.read_text()
            for p in md)
        checks["report attack paths section"] = any(
            "## Inferred Attack Paths" in p.read_text()
            for p in md)
        checks["attack paths artifact"] = any(
            p.name.startswith("attack_paths_") for p in reports.glob("*.json"))
        checks["report RCE paths section"] = any(
            "## RCE Escalation Paths" in p.read_text() for p in md)
        checks["report threat model section"] = any(
            "## Threat Model" in p.read_text() for p in md)
        checks["report test objects section"] = any(
            "## Test Objects" in p.read_text() for p in md)
        checks["threat model artifact"] = any(
            p.name.startswith("threat_model_") for p in reports.glob("*.json"))
        checks["report coverage outcomes"] = any(
            "## Coverage Outcomes" in p.read_text()
            and "ruled_out" in p.read_text() for p in md)
        checks["report corpus coverage"] = any(
            "## Corpus Coverage" in p.read_text()
            and "v1/orders" in p.read_text() for p in md)
        checks["corpus inventory artifact"] = (
            Path(tmp) / "corpus_inventory.json").is_file()
        checks["report exposure section"] = any(
            "## Exposure" in p.read_text() and
            "Score:" in p.read_text() for p in md)
        checks["exposure artifact"] = (Path(tmp) / "exposure.json").is_file()
        checks["report CVE correlation section"] = any(
            "## CVE Correlation" in p.read_text() and
            "CVE-2021-44228" in p.read_text() for p in md)
        checks["cve correlation artifact"] = (
            Path(tmp) / "cve_correlation.json").is_file()

        ok = all(checks.values())
        for name, val in checks.items():
            print(f"  [{'ok' if val else 'FAIL'}] {name}")
        print(f"[{'PASS' if ok else 'FAIL'}] harness e2e: "
              f"cli -> dispatch -> finding -> report")

    srv.shutdown()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
