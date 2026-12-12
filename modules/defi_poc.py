#!/usr/bin/env python3
"""defi_poc.py - Foundry fork-based DeFi PoC runner (gated by ALLOW_FOUNDRY=1)"""
import os, subprocess, tempfile, shutil
from pathlib import Path

FINDINGS = []

def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "defi_poc", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": evidence[:500]}
    FINDINGS.append(f)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    if evidence:
        print(f"   {evidence[:200]}")

TEMPLATE_BRANCHES = {"flash_loan": "flash_loan", "reentrancy": "reentrancy",
                     "price_manipulation": "price_manipulation", "default": "default"}
SAFE_GATE_ENV = "ALLOW_FOUNDRY"
PROJECT_ENV = "DEFI_POC_PROJECT"   # existing Foundry project to run
MATCH_ENV = "DEFI_POC_MATCH"       # test function to match
# The upstream template's only test is `testAttack`; matching `testExploit`
# silently selected nothing, so every template run was a false MEDIUM.
TEMPLATE_MATCH = "testAttack"
DEFAULT_MATCH = "testExploit"

def _forge_available():
    return shutil.which("forge") is not None

def _run(cmd, cwd, env=None, timeout=300):
    return subprocess.run(cmd, cwd=cwd, env=env or os.environ,
                          capture_output=True, text=True, timeout=timeout)

def run_foundry_poc(attack_type, rpc_url, fork_block=None,
                    match_test=None, keep_dir=False, project_path=None):
    if os.environ.get(SAFE_GATE_ENV) != "1":
        raise RuntimeError(f"Refusing without {SAFE_GATE_ENV}=1")
    if not _forge_available():
        raise RuntimeError("forge not found — install Foundry")
    branch = TEMPLATE_BRANCHES.get(attack_type, "default")
    # Run an existing project (e.g. a local lab or a hand-written PoC) when
    # one is supplied; otherwise scaffold the upstream template.
    project_path = project_path or os.environ.get(PROJECT_ENV)
    temp_workdir = None
    if project_path:
        workdir = Path(project_path).expanduser().resolve()
        if not (workdir / "foundry.toml").is_file():
            raise RuntimeError(f"no foundry.toml in {workdir}")
        match_test = (match_test or os.environ.get(MATCH_ENV)
                      or DEFAULT_MATCH)
    else:
        workdir = Path(tempfile.mkdtemp(prefix=f"poc_{attack_type}_"))
        temp_workdir = workdir
        init = _run(["forge", "init", str(workdir), "--template",
                     "immunefi-team/forge-poc-templates", "--branch", branch],
                    cwd=str(workdir.parent))
        if init.returncode != 0:
            raise RuntimeError(f"forge init failed: {init.stderr[:500]}")
        match_test = (match_test or os.environ.get(MATCH_ENV)
                      or TEMPLATE_MATCH)
    env = {**os.environ, "MAINNET_RPC_URL": rpc_url}
    if fork_block:
        env["FORK_BLOCK"] = str(fork_block)
    test = _run(["forge", "test", "--match-test", match_test, "-vvvv",
                 "--fork-url", rpc_url], cwd=str(workdir), env=env)
    result = {"exit": test.returncode, "stdout": test.stdout,
              "stderr": test.stderr, "dir": str(workdir),
              "match": match_test}
    if temp_workdir is not None and not keep_dir:
        shutil.rmtree(temp_workdir, ignore_errors=True)
    return result

def run(targets, auth_token=None, rpc_url=None,
        attack_types=("flash_loan", "reentrancy", "price_manipulation")):
    FINDINGS.clear()
    if not rpc_url:
        print("[!] defi_poc: no rpc_url — skipping")
        return FINDINGS

    # The "target" here is the RPC endpoint, not the web target, so probe it
    # directly. Non-HTTP transports (ipc/ws) are left to forge itself.
    if rpc_url.startswith("http"):
        import requests
        try:
            from modules._differential import probe_reachable, unreachable_report
        except ImportError:
            from _differential import probe_reachable, unreachable_report
        ok, why = probe_reachable(requests.Session(), rpc_url)
        if not ok:
            return unreachable_report(__name__, rpc_url, why)

    project = os.environ.get(PROJECT_ENV)
    match = os.environ.get(MATCH_ENV)
    for addr in targets:
        for attack in attack_types:
            try:
                res = run_foundry_poc(attack, rpc_url=rpc_url,
                                      project_path=project, match_test=match)
                combined = (res["stdout"] or "") + (res["stderr"] or "")
                if "No tests match" in combined or "No test match" in combined:
                    # Don't dress a misconfiguration up as an unconfirmed PoC.
                    finding("INFO",
                            f"PoC test not found: {res.get('match')} on {addr}",
                            addr, "Set DEFI_POC_MATCH to an existing test",
                            combined[-400:])
                elif res["exit"] == 0 and "Suite result: ok" in res["stdout"]:
                    finding("CRITICAL", f"Foundry PoC succeeded: {attack} on {addr}",
                            addr, f"match={res.get('match')}", res["stdout"][-800:])
                else:
                    finding("MEDIUM", f"PoC not confirmed: {attack} on {addr}",
                            addr, f"forge exit={res['exit']}",
                            (res["stderr"] or res["stdout"])[-400:])
            except Exception as e:
                finding("LOW", f"PoC runner error: {attack} on {addr}", addr, str(e)[:300], "")
    return FINDINGS
