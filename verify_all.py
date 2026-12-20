#!/usr/bin/env python3
"""Run every verify_*.py behavioural suite with a per-suite timeout."""
import subprocess
import sys

SUITES = [
    ("verify_scope.py", 120),
    ("verify_unscoped.py", 240),
    ("verify_api_recon.py", 240),
    ("verify_evidence.py", 120),
    ("verify_scanner_ingest.py", 120),
    ("verify_codeaudit.py", 120),
    ("verify_scope_lock.py", 120),
    ("verify_targets.py", 60),
    ("verify_target_manifest_harness.py", 180),
    ("verify_corpus.py", 60),
    ("verify_corpus_coverage.py", 90),
    ("verify_risk.py", 60),
    ("verify_audit.py", 60),
    ("verify_mission.py", 60),
    ("verify_egress_guard.py", 90),
    ("verify_p0_harness.py", 180),
    ("verify_audit_report.py", 180),
    ("verify_protected.py", 60),
    ("verify_credentials.py", 60),
    ("verify_cleanup_gate.py", 60),
    ("verify_reproduce.py", 90),
    ("verify_claims.py", 60),
    ("verify_no_secrets.py", 60),
    ("verify_har_dump.py", 60),
    ("verify_tools.py", 60),
    ("verify_profiles.py", 60),
    ("verify_identity.py", 120),
    ("verify_auth_bootstrap.py", 120),
    ("verify_auth_browser.py", 180),
    ("verify_provision.py", 150),
    ("verify_discover_http.py", 150),
    ("verify_triage.py", 120),
    ("verify_triage_gate.py", 120),
    ("verify_findings.py", 120),
    ("verify_provenance.py", 60),
    ("verify_exposure.py", 60),
    ("verify_cve_correlate.py", 90),
    ("verify_methodology.py", 150),
    ("verify_attack_graph.py", 120),
    ("verify_phase_coverage.py", 60),
    ("verify_bloodhound_ingest.py", 120),
    ("verify_cloud_identity.py", 150),
    ("verify_object_factory.py", 180),
    ("verify_xss_context.py", 300),
    ("verify_xss_multi.py", 300),
    ("verify_dom_xss.py", 300),
    ("verify_upload_xss.py", 600),
    ("verify_csp.py", 150),
    ("verify_mutate.py", 120),
    ("verify_command_injection.py", 240),
    ("verify_command_injection_shell_matrix.py", 60),
    ("verify_dependency_confusion.py", 180),
    ("verify_rce_paths.py", 120),
    ("verify_threat_model.py", 120),
    ("verify_ledger.py", 120),
    ("verify_case_ledger.py", 120),
    ("verify_redcat_adoption.py", 120),
    ("verify_coverage_outcomes.py", 180),
    ("verify_report_empty.py", 180),
    ("verify_src_audit.py", 120),
    ("verify_coverage_ledger.py", 120),
    ("verify_retest.py", 150),
    ("verify_authz.py", 150),
    ("verify_race.py", 150),
    ("verify_api_advanced_fp.py", 60),
    ("verify_graphql.py", 150),
    ("verify_flow.py", 150),
    ("verify_ssrf_proof.py", 150),
    ("verify_jwt.py", 150),
    ("verify_discovery.py", 150),
    ("verify_oauth.py", 150),
    ("verify_oidc.py", 120),
    ("verify_coverage.py", 180),
    ("verify_cache_poison.py", 120),
    ("verify_nextjs_rce.py", 120),
    ("verify_openapi.py", 150),
    ("verify_differential.py", 120),
    ("verify_idor.py", 120),
    ("verify_injection.py", 300),
    ("verify_injection_fp.py", 150),
    ("verify_sqli_entry.py", 150),
    ("verify_sqli_extract.py", 150),
    ("verify_ssrf.py", 120),
    ("verify_database.py", 120),
    ("verify_baas.py", 120),
    ("verify_observations.py", 120),
    ("verify_ranking.py", 60),
    ("verify_oracle.py", 60),
    ("verify_mobile.py", 120),
    ("verify_recon_api.py", 120),
    ("verify_subdomains.py", 120),
    ("verify_ports.py", 120),
    ("verify_tls.py", 120),
    ("verify_vhost.py", 120),
    ("verify_web3_wallet.py", 120),
    ("verify_planner.py", 60),
    ("verify_payloads.py", 60),
    ("verify_oob.py", 150),
    ("verify_oob_local.py", 120),
    ("verify_timeout_partial.py", 60),
    ("verify_oob_ext.py", 150),
    ("verify_blind_xss.py", 150),
    ("verify_oob_advanced.py", 180),
    ("verify_auth.py", 120),
    ("verify_cors.py", 120),
    ("verify_csrf.py", 150),
    ("verify_captcha.py", 150),
    ("verify_waf_evolve.py", 150),
    ("verify_framework.py", 120),
    ("verify_protocol.py", 120),
    ("verify_protocol_depth.py", 120),
    ("verify_cloud.py", 150),
    ("verify_websocket.py", 120),
    ("verify_websocket_depth.py", 120),
    ("verify_fileupload.py", 150),
    ("verify_business_logic.py", 150),
    ("verify_defi.py", 150),
    ("verify_defi_advanced.py", 120),
    ("verify_defi_depth.py", 150),
    ("verify_defi_poc.py", 150),
    ("verify_defi_training.py", 120),
    ("verify_offchain.py", 120),
    ("verify_defi_foundry_live.py", 300),
    ("verify_recon.py", 120),
    ("verify_path_probe.py", 120),
    ("verify_desync.py", 120),
    ("verify_creds_timing.py", 150),
    ("verify_admin_fp.py", 120),
    ("verify_eval.py", 420),
    ("verify_ai_app.py", 150),
    ("verify_shadow_api.py", 150),
    ("verify_redact.py", 120),
    ("verify_authz_signer.py", 300),
    ("verify_cli_modules.py", 300),
    ("verify_signing.py", 120),
    ("verify_knowledge.py", 120),
    ("verify_noise.py", 120),
    ("verify_ingest.py", 120),
    ("verify_nmap_ingest.py", 120),
    ("verify_agent_binding.py", 150),
    ("verify_wordpress.py", 120),
    ("verify_runtime.py", 180),
    ("verify_harness_e2e.py", 150),
    # 21 modules x dead/live isolated subprocesses, each with a 60s cap
    # (infra gets 90s). The suite total routinely exceeds 300s.
    ("verify_reachability.py", 900),
]


def run_once(script, timeout):
    try:
        p = subprocess.run([sys.executable, script],
                           capture_output=True, text=True, timeout=timeout)
        ok = p.returncode == 0
        lines = (p.stdout or p.stderr).strip().splitlines()
        detail = lines[-1][:160] if lines else ""
    except subprocess.TimeoutExpired:
        ok = False
        detail = f"TIMEOUT after {timeout}s"
    return ok, detail


def main():
    results = []
    retried = 0
    for script, timeout in SUITES:
        ok, detail = run_once(script, timeout)
        if not ok:
            # One retry: the suites drive real subprocesses and browsers, and a
            # transient timeout under load should not fail the whole gate. A
            # deterministic regression still fails both attempts.
            retried += 1
            print(f"[RETRY] {script:28} first attempt failed: {detail}")
            ok2, detail2 = run_once(script, timeout)
            if ok2:
                ok, detail = True, f"passed on retry (first: {detail})"
            else:
                ok, detail = False, f"{detail2} (retry; first: {detail})"
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] {script:28} {detail}")

    passed = sum(results)
    note = f" ({retried} retried)" if retried else ""
    print(f"\n{passed}/{len(results)} suites passed{note}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
