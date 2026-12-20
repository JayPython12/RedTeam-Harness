#!/usr/bin/env python3
"""Behavioural tests for policy-gated nuclei/bbot runner + ingestion helpers."""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import bbot_recon as B  # noqa: E402
import nuclei_scan as N  # noqa: E402
import scope as S  # noqa: E402


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    sc = S.Scope(engagement="scan-test", in_scope=["app.example.test"],
                 max_rps=7)

    # ── nuclei command policy ───────────────────────────────────
    cmd = N.build_nuclei_command(
        ["https://app.example.test"], "nuclei-out/baseline.jsonl", scope=sc,
        policy="active-safe", headers=["User-Agent: authorized-test"])
    joined = " ".join(cmd)
    cmd_ok = (
        "-duc" in cmd and "-ni" in cmd and "-jsonl" in cmd
        and "-update-templates" not in cmd and "-ut" not in cmd
        and "-severity" in cmd and "critical,high,medium" in cmd
        and "-etags" in joined and "dos" in joined and "intrusive" in joined
        and "brute-force" in joined and "network" in joined
        and "-rl" in cmd and "7" in cmd
        and "User-Agent: authorized-test" in cmd)
    check("nuclei active-safe command has offline/rate/exclusion gates",
          cmd_ok)
    if not cmd_ok:
        print(cmd)

    passive_refused = False
    try:
        N.build_nuclei_command(["https://app.example.test"], "x.jsonl",
                               scope=sc, policy="passive")
    except N.ScanPolicyError:
        passive_refused = True
    dast_refused = False
    try:
        N.build_nuclei_command(["https://app.example.test"], "x.jsonl",
                               scope=sc, policy="active-safe", dast=True)
    except N.ScanPolicyError:
        dast_refused = True
    update_refused = False
    try:
        N.build_nuclei_command(["https://app.example.test"], "x.jsonl",
                               scope=sc, policy="active-safe",
                               extra=["-update-templates"])
    except N.ScanPolicyError:
        update_refused = True
    loud_cmd = N.build_nuclei_command(
        ["https://app.example.test"], "x.jsonl", scope=sc, policy="loud",
        dast=True)
    check("nuclei policy gates refuse passive/dast-default/update and allow loud",
          passive_refused and dast_refused and update_refused
          and "-dast" in loud_cmd)

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        scope_path = td / "scope.yaml"
        scope_path.write_text(
            "engagement: scan-test\nin_scope: ['app.example.test']\n")
        args = N.argparse.Namespace(
            target=["https://app.example.test", "https://evil.example"],
            list=None, scope=str(scope_path), unscoped=False,
            policy="active-safe", name="baseline", output="out.jsonl",
            severity=N.SAFE_SEVERITIES, tags="", exclude_tags="",
            rate_limit=20, concurrency=25, bulk_size=25, header=[],
            templates=None, binary="nuclei", dast=False, extra=[],
            dry_run=True)
        target_refused = False
        try:
            N.run_scan(args)
        except N.ScanPolicyError as exc:
            target_refused = "out-of-scope" in str(exc)
        check("nuclei runner refuses out-of-scope targets", target_refused)

        # ── nuclei ingestion ────────────────────────────────────
        jsonl = td / "nuclei.jsonl"
        lines = [
            json.dumps({
                "template-id": "CVE-2026-0001", "type": "http",
                "host": "https://app.example.test",
                "matched-at": "https://app.example.test/admin",
                "info": {"name": "Example CVE", "severity": "high",
                         "tags": ["cve", "panel"]},
                "extracted-results": ["version 1.2.3"],
                "response": "HTTP 200 admin panel",
            }),
            json.dumps({
                "template-id": "CVE-2026-0001", "type": "http",
                "host": "https://app.example.test",
                "matched-at": "https://app.example.test/admin",
                "info": {"name": "Example CVE", "severity": "high",
                         "tags": ["cve", "panel"]},
                "extracted-results": ["version 1.2.3"],
            }),
            json.dumps({
                "template-id": "exposure", "type": "http",
                "host": "https://other.example",
                "matched-at": "https://other.example/.env",
                "info": {"name": "Exposed env", "severity": "critical"},
            }),
            "not-json",
            "{" + "x" * (N.MAX_LINE + 10) + "}",
        ]
        jsonl.write_text("\n".join(lines) + "\n")
        out = td / "findings.json"
        summary, findings = N.ingest_nuclei(
            jsonl, scope=S.Scope(in_scope=["app.example.test"]), output=out)
        ing_ok = (summary["events"] == 3 and summary["findings_written"] == 1
                  and summary["out_of_scope"] == 1
                  and summary["invalid_lines"] == 1
                  and summary["oversized_lines"] == 1
                  and findings[0]["confidence"] == "candidate"
                  and findings[0]["provenance"] == "import"
                  and findings[0]["severity"] == "HIGH"
                  and findings[0]["module"] == "nuclei"
                  and json.loads(out.read_text())[0]["template_id"] ==
                  "CVE-2026-0001")
        check("nuclei ingestion dedupes, bounds, filters scope, stays candidate",
              ing_ok)
        if not ing_ok:
            print(summary, findings)

        # ── bbot command policy ────────────────────────────────
        bcmd = B.build_bbot_command(
            ["app.example.test"], "bbot-output", "passive-subdoms",
            scope=sc, policy="passive", modules=B.PASSIVE_MODULES)
        bj = " ".join(bcmd)
        bcmd_ok = ("-s app.example.test" in bj and "-t " not in bj
                   and "--no-deps" in bcmd and "-n passive-subdoms" in bj
                   and "kitchen-sink" not in bj
                   and "-om json,txt" in bj)
        active_cmd = B.build_bbot_command(
            ["app.example.test"], "bbot-output", "takeover", scope=sc,
            policy="active-safe", modules=["sslcert", "robots"])
        passive_bad = False
        try:
            B.build_bbot_command(["app.example.test"], "o", "x", scope=sc,
                                 policy="passive", modules=["nuclei"])
        except B.BbotPolicyError:
            passive_bad = True
        ks_bad = False
        try:
            B.build_bbot_command(["app.example.test"], "o", "x", scope=sc,
                                 policy="loud", modules=["kitchen-sink"])
        except B.BbotPolicyError:
            ks_bad = True
        loud_no_modules = False
        try:
            B._module_list(
                type("A", (), {"modules": ""})(), "loud")
        except B.BbotPolicyError:
            loud_no_modules = True
        check("bbot passive/active/loud gates and --no-deps",
              bcmd_ok and "-t app.example.test" in " ".join(active_cmd)
              and passive_bad and ks_bad and loud_no_modules)

        # ── bbot ingestion ─────────────────────────────────────
        bbot_file = td / "bbot.jsonl"
        events = [
            {"type": "DNS_NAME", "data": "api.app.example.test",
             "host": "app.example.test", "resolved_hosts": ["203.0.113.5"],
             "scope_distance": 0, "module": "dnsresolve", "tags": ["dns"]},
            {"type": "URL", "data": "https://api.app.example.test/v1",
             "host": "api.app.example.test", "scope_distance": 0,
             "module": "hunt"},
            {"type": "FINDING", "data": "Exposed .git directory",
             "host": "app.example.test",
             "url": "https://app.example.test/.git/",
             "scope_distance": 0, "module": "filedownload",
             "severity": "medium", "description": "git metadata reachable"},
            {"type": "DNS_NAME", "data": "partner.other.example",
             "host": "other.example", "resolved_hosts": ["198.51.100.9"],
             "scope_distance": 1, "module": "crt", "tags": ["third-party"]},
            {"type": "EMAIL_ADDRESS", "data": "sec@example.test",
             "scope_distance": 0, "module": "pgp"},
            {"type": "VULNERABILITY", "data": "Bad DNS takeover",
             "host": "other.example", "scope_distance": 1,
             "module": "baddns"},
        ]
        bbot_file.write_text("\n".join(json.dumps(e) for e in events) + "\n")
        bf = td / "bbot-findings.json"
        bi = td / "bbot-intel.json"
        bsummary, bfindings, assets, intel = B.ingest_bbot(
            bbot_file, scope=S.Scope(in_scope=["app.example.test",
                                               "*.app.example.test"]),
            output=bf, intel_output=bi)
        bing_ok = (
            bsummary["events"] == 6
            and bsummary["findings_written"] == 1
            and bsummary["assets"] == 2
            and bsummary["intel_facts"] == 3
            and bsummary["out_of_scope"] == 2
            and bfindings[0]["confidence"] == "candidate"
            and bfindings[0]["provenance"] == "import"
            and bfindings[0]["severity"] == "MEDIUM"
            and all("other.example" not in a["data"] for a in assets)
            and any(i["data"] == "sec@example.test" for i in intel))
        check("bbot ingestion separates assets/leads/intel by scope_distance",
              bing_ok)
        if not bing_ok:
            print(bsummary, bfindings, assets, intel)

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
