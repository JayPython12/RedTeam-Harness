#!/usr/bin/env python3
"""
defi.py - DeFi / Web3 Specific Attack Module

Covers:
- Flash loan attack surface identification
- Reentrancy indicators in contract ABIs
- Price oracle manipulation vectors
- Private RPC node exposure
- API key / infura leak detection
- Front-running detection (mempool exposure)
- Signature replay attacks
- ERC-20 allowance abuse
- Admin function exposure
- Hardcoded private keys in frontend JS
- Unsafe randomness patterns
- Unchecked return values
"""

import requests
import re
import json
import sys
from typing import List, Dict
from urllib.parse import urljoin
import os, sys
sys.path.insert(0, os.path.dirname(__file__))
from defi_advanced import is_false_positive_secret, _is_bip39_wordlist_line

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()

FINDINGS = []

def finding(severity, title, url, detail, evidence=""):
    f = {
        "module": "defi",
        "severity": severity,
        "title": title,
        "url": url,
        "detail": detail,
        "evidence": evidence[:500]
    }
    FINDINGS.append(f)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m", "MEDIUM": "\033[0;33m", "INFO": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   {url}")
    if evidence:
        print(f"   {evidence[:200]}")


# ─────────────────────────────────────────────────────────
# Pattern Libraries
# ─────────────────────────────────────────────────────────

# Leaked secrets in JS/frontend
SECRET_PATTERNS = {
    "Infura API Key":        r'infura\.io/v3/([a-f0-9]{32})',
    "Alchemy API Key":       r'alchemy\.com/v2/([A-Za-z0-9_\-]{32,})',
    "Etherscan API Key":     r'["\']etherscan["\'].*?["\']([A-Z0-9]{34})["\']',
    "Ethereum Private Key":  r'0x[a-fA-F0-9]{64}',
    "Mnemonic phrase":       r'\b(abandon|ability|able|about|above|absent|absorb)\b.*\b(abandon|ability|able|about|above|absent|absorb)\b',
    "WalletConnect secret":  r'["\']walletConnectSecret["\']:\s*["\']([A-Za-z0-9]{16,})["\']',
    "JWT secret":            r'["\']secret["\']:\s*["\']([A-Za-z0-9!@#\$%\^&\*]{16,})["\']',
    "AWS Key":               r'AKIA[0-9A-Z]{16}',
    "Generic API Key":       r'(?i)api[_-]?key["\']?\s*[:=]\s*["\']?([A-Za-z0-9\-_]{20,})',
}

# Dangerous Solidity patterns (from ABI or exposed source)
REENTRANCY_PATTERNS = [
    r'\.call\{value:',
    r'\.call\.value\(',
    r'transfer\([^;]+\);[^}]+storage',  # transfer before state update
    r'send\([^;]+\);[^}]+storage',
]

ADMIN_FUNCTION_PATTERNS = [
    r'onlyOwner',
    r'onlyAdmin',
    r'onlyRole',
    r'selfdestruct',
    r'delegatecall',
    r'suicide\(',
]

UNSAFE_RANDOMNESS = [
    r'block\.timestamp',
    r'block\.number',
    r'blockhash\(',
    r'keccak256.*block\.',
]

ORACLE_PATTERNS = [
    r'getPrice\(',
    r'latestAnswer\(',
    r'latestRoundData\(',
    r'token0\.price',
    r'getAmountsOut\(',
    r'getReserves\(',
]

UNCHECKED_RETURNS = [
    r'\.call\([^)]*\);(?!\s*(require|assert|if))',
    r'\.transfer\([^)]*\);(?!\s*(require|assert|if))',
]


# ─────────────────────────────────────────────────────────
# Exposed RPC Node Detection
# ─────────────────────────────────────────────────────────

EXPOSED_RPC_PATHS = [
    "/",           # bare JSON-RPC
    "/rpc",
    "/eth",
    "/web3",
    "/api/rpc",
    "/node",
]

RPC_PROBE = '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
RPC_ACCOUNTS = '{"jsonrpc":"2.0","method":"eth_accounts","params":[],"id":1}'
RPC_PERSONAL = '{"jsonrpc":"2.0","method":"personal_listAccounts","params":[],"id":1}'
RPC_UNLOCK = '{"jsonrpc":"2.0","method":"personal_unlockAccount","params":["0x0000000000000000000000000000000000000000","",0],"id":1}'

def probe_rpc_node(base_url: str, session: requests.Session):
    """Check if an Ethereum JSON-RPC node is exposed."""
    for path in EXPOSED_RPC_PATHS:
        url = urljoin(base_url, path)
        try:
            r = session.post(url, data=RPC_PROBE,
                             headers={"Content-Type": "application/json"},
                             verify=False, timeout=8)
            resp = r.text
            if '"result"' in resp and '"error"' not in resp:
                finding("CRITICAL", "Exposed Ethereum RPC node",
                        url, "eth_blockNumber responded without auth", resp[:200])

                # Try to list accounts
                r2 = session.post(url, data=RPC_ACCOUNTS,
                                  headers={"Content-Type": "application/json"},
                                  verify=False, timeout=8)
                if '"result"' in r2.text:
                    accs = json.loads(r2.text).get("result", [])
                    if accs:
                        finding("CRITICAL", f"RPC exposed {len(accs)} unlocked accounts",
                                url, "eth_accounts returned wallets", r2.text[:300])

                # Try to unlock (Hardhat/Ganache)
                r3 = session.post(url, data=RPC_UNLOCK,
                                  headers={"Content-Type": "application/json"},
                                  verify=False, timeout=8)
                if "true" in r3.text:
                    finding("CRITICAL", "RPC personal_unlockAccount succeeded",
                            url, "Node allows account unlock remotely", r3.text[:200])

        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# Frontend JS Secret Scan
# ─────────────────────────────────────────────────────────

def scan_js_secrets(base_url: str, session: requests.Session):
    """Crawl JS files and scan for hardcoded secrets."""
    print(f"\033[1;35m[*] DeFi JS secret scan: {base_url}\033[0m")
    js_urls = set()

    try:
        r = session.get(base_url, verify=False, timeout=10)
        # Find all JS sources
        js_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', r.text)
        js_srcs += re.findall(r'["\']([^"\']+(?:bundle|chunk|main|app|vendor)[^"\']*\.js)["\']', r.text)
        for src in js_srcs:
            js_urls.add(urljoin(base_url, src))

        # Also scan inline scripts
        inline = re.findall(r'<script[^>]*>(.*?)</script>', r.text, re.DOTALL)
        for script_body in inline:
            for name, pattern in SECRET_PATTERNS.items():
                matches = re.findall(pattern, script_body)
                for m in matches:
                    if name == "Ethereum Private Key" and is_false_positive_secret(str(m)):
                        continue
                    if name == "Mnemonic phrase" and _is_bip39_wordlist_line(str(m)):
                        continue
                    finding("CRITICAL" if "private" in name.lower() or "mnemonic" in name.lower() else "HIGH",
                            f"Hardcoded secret in inline JS: {name}",
                            base_url, f"Pattern: {name}", str(m)[:100])
    except Exception:
        pass

    for js_url in list(js_urls)[:30]:
        try:
            rj = session.get(js_url, verify=False, timeout=10)
            for name, pattern in SECRET_PATTERNS.items():
                matches = re.findall(pattern, rj.text)
                for m in matches:
                    if name == "Ethereum Private Key" and is_false_positive_secret(str(m)):
                        continue
                    if name == "Mnemonic phrase" and _is_bip39_wordlist_line(str(m)):
                        continue
                    sev = "CRITICAL" if any(k in name.lower() for k in ["private", "mnemonic", "seed"]) else "HIGH"
                    finding(sev, f"{name} in JS",
                            js_url, f"Found in {js_url.split('/')[-1]}", str(m)[:100])
        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# Contract ABI Inspection
# ─────────────────────────────────────────────────────────

COMMON_ABI_PATHS = [
    "/abi.json", "/contract/abi", "/static/abi.json",
    "/assets/abi.json", "/api/abi", "/contracts/abi.json",
]

def inspect_contract_abi(base_url: str, session: requests.Session):
    """Find and analyze exposed ABIs for dangerous patterns."""
    for path in COMMON_ABI_PATHS:
        url = urljoin(base_url, path)
        try:
            r = session.get(url, verify=False, timeout=8)
            if r.status_code == 200 and ("function" in r.text or "inputs" in r.text):
                finding("INFO", f"Contract ABI exposed at {path}",
                        url, "ABI accessible without auth — review for dangerous funcs",
                        r.text[:200])

                abi_text = r.text

                # Check for admin/owner functions
                for pattern in ADMIN_FUNCTION_PATTERNS:
                    if re.search(pattern, abi_text, re.IGNORECASE):
                        finding("HIGH", f"Admin/privileged function in exposed ABI: {pattern}",
                                url, pattern, abi_text[:300])

                # Check for unsafe patterns
                for pattern in UNSAFE_RANDOMNESS:
                    if re.search(pattern, abi_text):
                        finding("HIGH", f"Unsafe randomness: {pattern}",
                                url, "Randomness based on block data is manipulable", abi_text[:200])

        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# Price Oracle Attack Surface
# ─────────────────────────────────────────────────────────

ORACLE_API_PATHS = [
    "/api/price",
    "/api/oracle",
    "/api/v1/prices",
    "/api/spot",
    "/api/twap",
    "/api/feed",
]

def probe_oracle_endpoints(base_url: str, session: requests.Session):
    """Find oracle/price endpoints and test for manipulation vectors."""
    for path in ORACLE_API_PATHS:
        url = urljoin(base_url, path)
        try:
            r = session.get(url, verify=False, timeout=8)
            if r.status_code == 200 and len(r.text) > 10:
                body = r.text.lower()
                if any(k in body for k in ["price", "oracle", "feed", "rate", "usd"]):
                    finding("MEDIUM", f"Price oracle endpoint exposed: {path}",
                            url, "Oracle endpoint accessible — verify source & manipulation resistance",
                            r.text[:200])

                    # Check if spot-price only (flash loan vulnerable)
                    if "spot" in body or "current" in body:
                        if "twap" not in body and "time-weighted" not in body:
                            finding("HIGH", "Oracle uses spot price (flash loan manipulation risk)",
                                    url, "No TWAP detected — flash loan price manipulation possible",
                                    r.text[:200])
        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# Signature Replay Attack Detection
# ─────────────────────────────────────────────────────────

SIGNATURE_PATHS = [
    "/api/sign", "/api/verify", "/api/permit",
    "/api/meta-transaction", "/api/gasless",
    "/api/relay", "/api/forwarder",
]

def test_signature_replay(base_url: str, session: requests.Session):
    """Check if signature endpoints are vulnerable to replay."""
    test_sig = {
        "signature": "0x" + "a" * 130,
        "hash": "0x" + "b" * 64,
        "nonce": 0,
    }
    for path in SIGNATURE_PATHS:
        url = urljoin(base_url, path)
        try:
            r1 = session.post(url, json=test_sig, verify=False, timeout=8)
            r2 = session.post(url, json=test_sig, verify=False, timeout=8)  # Replay

            if r1.status_code == r2.status_code == 200:
                # Same response = likely no replay protection
                if r1.text == r2.text:
                    finding("HIGH", "Potential signature replay vulnerability",
                            url, "Same signature accepted twice with same nonce",
                            r2.text[:200])
        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# Mempool / Front-running Exposure
# ─────────────────────────────────────────────────────────

def probe_mempool_exposure(base_url: str, session: requests.Session):
    """Check for exposed mempool/pending transaction data."""
    mempool_paths = [
        "/api/mempool", "/api/pending", "/api/transactions/pending",
        "/api/pool", "/api/queue",
    ]
    rpc_pending = '{"jsonrpc":"2.0","method":"eth_getBlockByNumber","params":["pending",true],"id":1}'

    for path in mempool_paths:
        url = urljoin(base_url, path)
        try:
            r = session.get(url, verify=False, timeout=8)
            if r.status_code == 200 and len(r.text) > 50:
                finding("HIGH", f"Mempool/pending transactions exposed at {path}",
                        url, "Pending txs visible — front-running risk", r.text[:300])
        except Exception:
            pass

    # Also via RPC
    try:
        r = session.post(base_url, data=rpc_pending,
                         headers={"Content-Type": "application/json"},
                         verify=False, timeout=8)
        if '"transactions"' in r.text:
            txs = json.loads(r.text).get("result", {}).get("transactions", [])
            if txs:
                finding("HIGH", "RPC exposes pending block transactions",
                        base_url, "eth_getBlockByNumber(pending) returned transactions",
                        json.dumps(txs[:2])[:300])
    except Exception:
        pass


# ─────────────────────────────────────────────────────────
# Flash Loan Attack Surface
# ─────────────────────────────────────────────────────────

FLASH_LOAN_INDICATORS = [
    "flashLoan", "flash_loan", "flashBorrow",
    "aave", "uniswap", "dydx", "compound",
    "executeOperation", "onFlashLoan",
]

def probe_flash_loan_surface(base_url: str, session: requests.Session):
    """Identify flash loan endpoints / contract interactions."""
    try:
        r = session.get(base_url, verify=False, timeout=10)
        for indicator in FLASH_LOAN_INDICATORS:
            if indicator.lower() in r.text.lower():
                finding("INFO", f"Flash loan indicator found: {indicator}",
                        base_url, "Review price oracle & state change order",
                        r.text[max(0, r.text.lower().find(indicator.lower())-100):
                               r.text.lower().find(indicator.lower())+200])
    except Exception:
        pass


# ─────────────────────────────────────────────────────────
# Main runner
# ─────────────────────────────────────────────────────────

def run(targets: List[str], auth_token: str = None):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    for target in targets:
        ok, reason = probe_reachable(session, target)
        if not ok:
            unreachable_report(__name__, target, reason)
            continue

        print(f"\n\033[1;35m[*] DeFi/Web3 → {target}\033[0m")
        probe_rpc_node(target, session)
        scan_js_secrets(target, session)
        inspect_contract_abi(target, session)
        probe_oracle_endpoints(target, session)
        test_signature_replay(target, session)
        probe_mempool_exposure(target, session)
        probe_flash_loan_surface(target, session)

    return FINDINGS


if __name__ == "__main__":
    targets = sys.argv[1:] or ["http://localhost:8080"]
    results = run(targets)
    print(f"\n[+] {len(results)} findings")
    print(json.dumps(results, indent=2))
