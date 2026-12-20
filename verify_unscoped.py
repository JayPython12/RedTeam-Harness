#!/usr/bin/env python3
"""Behavioural tests for explicit unscoped/open engagement mode.

Covers scope semantics, egress guard, mission preflight, and harness CLI
behaviour, while confirming that scoped mode and missing-scope defaults stay
fail-closed.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, ".")
import mission  # noqa: E402
import scope as S  # noqa: E402
import requests  # noqa: E402
import audit  # noqa: E402

COUNT = {"n": 0}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self):
        COUNT["n"] += 1
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_OPTIONS = _send


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    # ── Scope semantics ─────────────────────────────────────────
    op = S.Scope.open(engagement="open-test", exclude=["*.blocked.test",
                                                       "10.9.0.0/16"])
    check("open scope permits arbitrary public hosts",
          op.permits_url("https://anything.example/path")
          and op.permits_host("internal.corp"))
    check("open scope permits private/loopback addresses",
          op.permits_url("http://127.0.0.1:8080/x")
          and op.permits_ip("10.1.2.3", host="internal.corp")
          and op.permits_ip("192.168.1.10", host="192.168.1.10"))
    check("open scope still honors exclusions",
          not op.permits_url("https://a.blocked.test/")
          and not op.permits_host("a.blocked.test")
          and not op.permits_ip("10.9.1.1", host="10.9.1.1"))
    check("open scope summary records mode",
          "mode=unscoped" in op.summary() and "in_scope=(open)" in op.summary())
    allowed, reason = op.explain("https://random.example/")
    check("open explain reason", allowed and "unscoped" in reason)

    conflict = False
    try:
        S.Scope(in_scope=["example.test"], unscoped=True)
    except ValueError:
        conflict = True
    check("open scope cannot also define in_scope", conflict)

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        ypath = td / "open.yaml"
        ypath.write_text(
            "engagement: open-yaml\nmode: open\nmax_rps: 3\n"
            "exclude: ['bad.test']\n")
        sc = S.Scope.load(ypath)
        jpath = td / "open.json"
        jpath.write_text(json.dumps(
            {"engagement": "open-json", "unscoped": True}))
        scj = S.Scope.load(jpath)
        check("load mode: open and unscoped: true",
              sc.unscoped and sc.max_rps == 3.0 and sc.permits_url("https://x.test")
              and not sc.permits_url("https://bad.test")
              and scj.unscoped and scj.permits_url("http://10.0.0.5"))
        bad = td / "bad.yaml"
        bad.write_text("engagement: x\nmode: nonsense\n")
        bad_raised = False
        try:
            S.Scope.load(bad)
        except ValueError:
            bad_raised = True
        check("unknown scope mode rejected", bad_raised)
        scoped_empty = S.Scope()
        check("default empty scope remains fail-closed",
              not scoped_empty.unscoped
              and not scoped_empty.permits_url("https://anything.test"))
        both = False
        try:
            S.resolve_scope(str(ypath), unscoped=True)
        except ValueError:
            both = True
        neither = False
        try:
            S.resolve_scope()
        except ValueError:
            neither = True
        check("resolve_scope requires one explicit mode", both and neither)

        # ── Mission open mode ───────────────────────────────────
        m_open = td / "mission-open.yaml"
        m_open.write_text(
            "engagement: open-mission\n"
            "authorization: 'SOW-open-1'\n"
            "mode: open\n"
            "allowed_risk: [read]\n"
            "allowed_modules: [cors]\n")
        m = mission.Mission.load(m_open)
        ok, reasons = m.preflight()
        check("open mission passes preflight without scope file",
              ok and not reasons and m.scope.unscoped and m.scope_path is None)
        m_noauth = td / "mission-open-noauth.yaml"
        m_noauth.write_text("engagement: x\nmode: open\nallowed_risk: [read]\n")
        ok2, reasons2 = mission.Mission.load(m_noauth).preflight()
        check("open mission still requires authorization",
              not ok2 and any("authorization" in r for r in reasons2))

        m_scoped = td / "scope-scoped.yaml"
        m_scoped.write_text("engagement: x\nin_scope: ['example.test']\n")
        m_conflict = td / "mission-conflict.yaml"
        m_conflict.write_text(
            "engagement: x\nauthorization: 'a'\nmode: open\n"
            "scope: scope-scoped.yaml\n")
        conflict_rejected = False
        try:
            mission.Mission.load(m_conflict)
        except mission.MissionError:
            conflict_rejected = True
        check("mission open conflicts with scoped scope file", conflict_rejected)

        # ── Egress guard stays active in open mode ──────────────
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            COUNT["n"] = 0
            S.install_guard(S.Scope.open(engagement="guard-open"))
            r = requests.get(base + "/", timeout=3)
            open_ok = r.status_code == 200 and COUNT["n"] == 1

            # Exclusions still block at the guard, proving it is installed.
            S.install_guard(S.Scope.open(
                engagement="guard-open-exclude", exclude=["127.0.0.1"]))
            blocked = False
            try:
                requests.get(base + "/", timeout=3)
            except S.ScopeViolation:
                blocked = True
            check("open guard allows loopback and enforces excludes",
                  open_ok and blocked and COUNT["n"] == 1)
        finally:
            S.uninstall_guard()

        # ── Harness CLI behaviour ───────────────────────────────
        def run_harness(args):
            return subprocess.run(
                [sys.executable, "harness.py"] + args,
                capture_output=True, text=True, timeout=120, cwd=".")

        out_plain = td / "out-plain"
        p_refuse = run_harness(["-t", base, "--modules", "cors",
                                "-o", str(out_plain), "--module-timeout", "20"])
        check("harness refuses implicit no-scope run",
              p_refuse.returncode == 2
              and "refusing to run without a scope file"
              in (p_refuse.stdout + p_refuse.stderr)
              and not out_plain.exists())

        p_both = run_harness(["-t", base, "--scope", str(m_scoped),
                              "--unscoped", "--modules", "cors",
                              "-o", str(td / "out-both")])
        check("harness rejects --scope with --unscoped",
              p_both.returncode == 2 and "not both" in
              (p_both.stdout + p_both.stderr))

        out_open = td / "out-open"
        p_open = run_harness([
            "-t", base, "--unscoped", "--modules", "cors",
            "--max-rps", "20", "--module-timeout", "30",
            "-o", str(out_open), "--audit", str(td / "open-audit.jsonl")])
        open_cli_ok = (p_open.returncode == 0
                       and "[SCOPE] open mode" in p_open.stdout)
        md = sorted((out_open / "reports").glob("report_*.md")) if out_open.exists() else []
        text = md[-1].read_text() if md else ""
        report_ok = ("**Mode:** unscoped" in text
                     and "open — no host allowlist" in text)
        ok_audit, _, _ = audit.verify(td / "open-audit.jsonl")
        events = [json.loads(line) for line in
                  (td / "open-audit.jsonl").read_text().splitlines()
                  if line.strip()] if (td / "open-audit.jsonl").exists() else []
        start = next((e for e in events if e["action"] == "run_start"), {})
        audit_ok = (ok_audit
                    and (start.get("metadata") or {}).get("scope_mode") == "unscoped")
        check("harness --unscoped run succeeds with open report + audit",
              open_cli_ok and report_ok and audit_ok)
        if not (open_cli_ok and report_ok and audit_ok):
            print((p_open.stdout + p_open.stderr)[-1200:])

        open_yaml = td / "open-file.yaml"
        open_yaml.write_text(
            "engagement: open-file\nmode: open\nmax_rps: 20\n")
        out_file = td / "out-file"
        p_file = run_harness([
            "-t", base, "--scope", str(open_yaml), "--modules", "cors",
            "--module-timeout", "30", "-o", str(out_file)])
        check("scope file mode: open works",
              p_file.returncode == 0
              and "[SCOPE] open mode" in p_file.stdout)

        excluded_yaml = td / "open-exclude.yaml"
        excluded_yaml.write_text(
            "engagement: open-exclude\nmode: open\n"
            "exclude: ['127.0.0.1']\n")
        p_excl = run_harness([
            "-t", base, "--scope", str(excluded_yaml), "--modules", "cors",
            "-o", str(td / "out-exclude")])
        check("open scope file exclusions still block target",
              p_excl.returncode == 2
              and "refusing out-of-scope targets" in
              (p_excl.stdout + p_excl.stderr))

        # Open mission without a scope file.
        mission_file = td / "mission-cli.yaml"
        mission_file.write_text(
            "engagement: open-mission-cli\n"
            "authorization: 'SOW-open-cli'\n"
            "mode: open\n"
            "allowed_risk: [read]\n"
            "allowed_modules: [cors]\n"
            "stop_file: open-mission.stop\n"
            "budget:\n  max_requests: 100\n  max_seconds: 30\n")
        out_mission = td / "out-mission"
        p_mission = run_harness([
            "-t", base, "--mission", str(mission_file), "--modules", "cors",
            "--module-timeout", "30", "-o", str(out_mission),
            "--audit", str(td / "mission-audit.jsonl")])
        m_md = sorted((out_mission / "reports").glob("report_*.md")) \
            if out_mission.exists() else []
        m_ok = (p_mission.returncode == 0 and m_md
                and "**Mode:** unscoped" in m_md[-1].read_text())
        if m_ok:
            ok_m, _, _ = audit.verify(td / "mission-audit.jsonl")
            m_ok = ok_m
        check("open mission runs without a scope file", m_ok)
        if not m_ok:
            print((p_mission.stdout + p_mission.stderr)[-1200:])

        # Helpers accept the same explicit open mode.
        from discover_http import discover
        before = COUNT["n"]
        eps, gql, routes = discover(base, scope=S.Scope.open(engagement="d"))
        check("discover_http accepts open scope",
              isinstance(eps, list) and isinstance(routes, list)
              and COUNT["n"] > before)

        srv.shutdown()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
