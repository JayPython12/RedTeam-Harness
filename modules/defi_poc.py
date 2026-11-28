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

def _forge_available():
    return shutil.which("forge") is not None

def _run(cmd, cwd, env=None, timeout=300):
    return subprocess.run(cmd, cwd=cwd, env=env or os.environ,
                          capture_output=True, text=True, timeout=timeout)

def run_foundry_poc(attack_type, rpc_url, fork_block=None,
                    match_test="testExploit", keep_dir=False):
    if os.environ.get(SAFE_GATE_ENV) != "1":
        raise RuntimeError(f"Refusing without {SAFE_GATE_ENV}=1")
    if not _forge_available():
        raise RuntimeError("forge not found — install Foundry")
    branch = TEMPLATE_BRANCHES.get(attack_type, "default")
    workdir = Path(tempfile.mkdtemp(prefix=f"poc_{attack_type}_"))
    init = _run(["forge", "init", str(workdir), "--template",
                 "immunefi-team/forge-poc-templates", "--branch", branch],
                cwd=str(workdir.parent))
    if init.returncode != 0:
        raise RuntimeError(f"forge init failed: {init.stderr[:500]}")
    env = {**os.environ, "MAINNET_RPC_URL": rpc_url}
    if fork_block:
        env["FORK_BLOCK"] = str(fork_block)
    test = _run(["forge", "test", "--match-test", match_test, "-vvvv",
                 "--fork-url", rpc_url], cwd=str(workdir), env=env)
    result = {"exit": test.returncode, "stdout": test.stdout,
              "stderr": test.stderr, "dir": str(workdir)}
    if not keep_dir:
        shutil.rmtree(workdir, ignore_errors=True)
    return result

def run(targets, auth_token=None, rpc_url=None,
        attack_types=("flash_loan", "reentrancy", "price_manipulation")):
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

    for addr in targets:
        for attack in attack_types:
            try:
                res = run_foundry_poc(attack, rpc_url=rpc_url)
                if res["exit"] == 0 and "Suite result: ok" in res["stdout"]:
                    finding("CRITICAL", f"Foundry PoC succeeded: {attack} on {addr}",
                            addr, f"branch={attack}", res["stdout"][-800:])
                else:
                    finding("MEDIUM", f"PoC not confirmed: {attack} on {addr}",
                            addr, f"forge exit={res['exit']}",
                            (res["stderr"] or res["stdout"])[-400:])
            except Exception as e:
                finding("LOW", f"PoC runner error: {attack} on {addr}", addr, str(e)[:300], "")
    return FINDINGS
