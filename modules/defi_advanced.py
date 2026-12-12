#!/usr/bin/env python3
"""
defi_advanced.py - Advanced DeFi / Web3 Security Module

Covers:
- ERC-20 unlimited approve() / transferFrom() griefing patterns
- Upgradeable proxy vulnerability detection (EIP-1967, EIP-897)
- Uninitialized proxy implementation slots
- Storage collision in proxy contracts
- Cross-chain bridge validation issues (replay, missing sender checks)
- NFT metadata centralization (tokenURI → off-chain, takeover risk)
- ERC-2612 permit() signature phishing (gasless approval theft)
- Multicall() with ETH value forwarding (reentrancy via multicall)
- Hardcoded deprecated/test contract addresses in JS bundles
- Infura/Alchemy key scope abuse (eth_sendRawTransaction test)
- Front-running surface identification (DEX, NFT mint patterns)
- Dangerous ABI patterns (selfdestruct, delegatecall to arg, tx.origin auth)
- ERC-20 event log scanning for suspicious token transfers
- Contract ownership renounce/transfer detection
"""

import requests
import sys
import re
import json
import time
from urllib.parse import urljoin
from typing import List, Optional, Dict

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

try:
    from modules import defi_depth as onchain_depth
except ImportError:  # direct execution from modules/
    import defi_depth as onchain_depth

requests.packages.urllib3.disable_warnings()

FINDINGS = []

# Try to import web3
try:
    from web3 import Web3
    WEB3_AVAILABLE = True
except ImportError:
    WEB3_AVAILABLE = False


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "defi_advanced", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": evidence[:500]}
    FINDINGS.append(f)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   {url}")
    if evidence:
        print(f"   {evidence[:150]}")


def rpc_call(rpc_url: str, method: str, params=None, session=None) -> Optional[dict]:
    """Make a JSON-RPC call."""
    if params is None:
        params = []
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    if session is None:
        session = requests.Session()
    try:
        r = session.post(rpc_url, json=payload, verify=False, timeout=10)
        return r.json()
    except Exception:
        return None


# ─────────────────────────────────────────────────────────
# ERC-20 Unlimited Approve / TransferFrom Griefing
# ─────────────────────────────────────────────────────────

# Function selectors
UNLIMITED_APPROVE_SELECTOR = "0x095ea7b3"  # approve(address,uint256)
TRANSFER_FROM_SELECTOR     = "0x23b872dd"  # transferFrom(address,address,uint256)
APPROVE_FOR_ALL_SELECTOR   = "0xa22cb465"  # setApprovalForAll(address,bool) — ERC-721/1155

MAX_UINT256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"


def analyze_abi_for_approve_griefing(abi: list, contract_address: str, rpc_url: str):
    """
    Record ERC-20/721 approval surfaces as review leads.

    Presence of approve()/transferFrom() alone is not a vulnerability, so these
    stay INFO; the concrete allowance read lives in defi_depth.
    """
    function_names = [f.get("name", "") for f in abi if f.get("type") == "function"]

    if "approve" in function_names:
        finding("INFO",
                "ERC-20 approve() surface present",
                contract_address,
                "approve(address,uint256) is standard; no on-chain cap detected in ABI",
                "Review allowance limits and approval UX")

    if "transferFrom" in function_names:
        finding("INFO",
                "ERC-20 transferFrom() surface present",
                contract_address,
                "allowance behaviour requires source review",
                "Not a finding on its own")

    if "setApprovalForAll" in function_names:
        finding("INFO",
                "ERC-721/1155 setApprovalForAll() surface present",
                contract_address,
                "operator approvals are a phishing target",
                "Review approval warning UX")


# ─────────────────────────────────────────────────────────
# Upgradeable Proxy Detection (EIP-1967, EIP-897, OpenZeppelin)
# ─────────────────────────────────────────────────────────

# EIP-1967 storage slots
IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
ADMIN_SLOT          = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
BEACON_SLOT         = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"

# EIP-897 delegate proxy
PROXY_TYPE_SELECTOR = "0x4555d5c9"  # proxyType()
IMPLEMENTATION_SELECTOR = "0x5c60da1b"  # implementation()

INITIALIZE_SELECTOR = "0x8129fc1c"  # initialize()
INIT_WITH_OWNER_SELECTOR = "0x19ab453c"  # initialize(address)


def test_proxy_vulnerabilities(contract_address: str, rpc_url: str, session):
    """
    Detect upgradeable proxy patterns and check for:
    - Uninitialized implementation
    - Admin slot accessible
    - Storage collision
    """
    print(f"\033[1;35m[*] Proxy vulnerability: {contract_address}\033[0m")

    # Read EIP-1967 implementation slot
    result = rpc_call(rpc_url, "eth_getStorageAt",
                      [contract_address, IMPLEMENTATION_SLOT, "latest"], session)
    if result and result.get("result"):
        raw = result["result"]
        if raw != "0x" + "0" * 64:
            # Non-zero implementation address
            impl_addr = "0x" + raw[-40:]
            finding("MEDIUM",
                    f"EIP-1967 upgradeable proxy detected",
                    contract_address,
                    f"Implementation: {impl_addr}",
                    "Test for uninitialized implementation and storage collision")

            # Check if implementation is initialized (call initialize())
            init_result = rpc_call(rpc_url, "eth_call",
                                   [{"to": impl_addr, "data": INITIALIZE_SELECTOR}, "latest"],
                                   session)
            if init_result and "error" not in str(init_result):
                result_data = init_result.get("result", "0x")
                if result_data != "0x":
                    finding("CRITICAL",
                            "Proxy implementation may be uninitialized — takeover possible",
                            contract_address,
                            f"initialize() on implementation {impl_addr} returned data",
                            "Direct initialize() call on implementation could allow storage hijack")

    # Read admin slot
    admin_result = rpc_call(rpc_url, "eth_getStorageAt",
                            [contract_address, ADMIN_SLOT, "latest"], session)
    if admin_result and admin_result.get("result"):
        raw = admin_result["result"]
        if raw != "0x" + "0" * 64:
            admin_addr = "0x" + raw[-40:]
            if admin_addr.lower() not in ["0x" + "0" * 40]:
                finding("HIGH",
                        f"Proxy admin address readable from storage slot",
                        contract_address,
                        f"Admin: {admin_addr}",
                        "Target admin for social engineering / key theft")


# ─────────────────────────────────────────────────────────
# ERC-2612 Permit() Signature Phishing
# ─────────────────────────────────────────────────────────

PERMIT_SELECTOR = "0xd505accf"  # permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
DOMAIN_SEPARATOR_SELECTOR = "0x3644e515"  # DOMAIN_SEPARATOR()
NONCES_SELECTOR = "0x7ecebe00"  # nonces(address)


def test_permit_phishing_surface(abi: list, contract_address: str, rpc_url: str, session):
    """
    Detect permit() (ERC-2612) in ABI.
    Permit allows gasless approvals via signature — high-value phishing target.
    """
    function_names = [f.get("name", "") for f in abi if f.get("type") == "function"]

    if "permit" in function_names:
        # Verify DOMAIN_SEPARATOR exists
        ds_result = rpc_call(rpc_url, "eth_call",
                             [{"to": contract_address, "data": DOMAIN_SEPARATOR_SELECTOR}, "latest"],
                             session)
        has_domain_sep = ds_result and ds_result.get("result", "0x") != "0x"

        finding("HIGH",
                "ERC-2612 permit() detected — phishing/signature replay risk",
                contract_address,
                "permit() allows gasless approvals — attackers phish for permit signatures",
                f"DOMAIN_SEPARATOR present: {has_domain_sep}. "
                "Frontend should warn: permit signature grants full token access")


# ─────────────────────────────────────────────────────────
# Multicall() with ETH Value (Reentrancy via Multicall)
# ─────────────────────────────────────────────────────────

MULTICALL_SELECTORS = [
    "0xac9650d8",  # multicall(bytes[])
    "0x1f0464d1",  # multicall(uint256,bytes[])
    "0x5ae401dc",  # multicall(uint256,bytes[])
]

PAYABLE_MULTICALL_SELECTOR = "0xac9650d8"


def test_multicall_reentrancy(abi: list, contract_address: str, rpc_url: str, session):
    """
    Detect multicall() that is payable — enables ETH forwarding + reentrancy.
    """
    for fn in abi:
        if fn.get("type") != "function":
            continue
        name = fn.get("name", "")
        if "multicall" not in name.lower():
            continue

        is_payable = fn.get("stateMutability") == "payable"
        inputs = fn.get("inputs", [])
        if not is_payable:
            # Non-payable multicall is standard plumbing; do not flag it.
            continue

        finding("MEDIUM",
                f"Payable multicall() detected: {name}",
                contract_address,
                f"stateMutability: {fn.get('stateMutability')} — inputs: {len(inputs)}",
                "Payable multicall can forward ETH to arbitrary calls; "
                "test for reentrancy via recursive self-calls with ETH")


# ─────────────────────────────────────────────────────────
# NFT Metadata Centralization
# ─────────────────────────────────────────────────────────

TOKEN_URI_SELECTOR = "0xc87b56dd"  # tokenURI(uint256)
BASE_URI_SELECTOR  = "0x6c0360eb"  # baseURI()

CENTRALIZED_URI_PATTERNS = [
    r"https://", r"http://", r"ipfs\.infura\.io",
    r"api\.", r"cdn\.", r"storage\.",
]

DECENTRALIZED_URI_PATTERNS = [
    r"ipfs://", r"ar://", r"Qm[A-Za-z0-9]{44}", r"baf[a-z2-7]{55}",
]


def test_nft_metadata_centralization(abi: list, contract_address: str,
                                      rpc_url: str, session):
    """
    Check if NFT tokenURI points to centralized server (takedown/redirect risk).
    """
    function_names = [f.get("name", "") for f in abi if f.get("type") == "function"]

    if "tokenURI" not in function_names and "uri" not in function_names:
        return

    # Try to call tokenURI(1) — token ID 1
    # ABI-encode tokenURI(1)
    call_data = TOKEN_URI_SELECTOR + "0" * 63 + "1"
    result = rpc_call(rpc_url, "eth_call",
                      [{"to": contract_address, "data": call_data}, "latest"], session)

    if not result or not result.get("result"):
        return

    raw = result["result"]
    if raw == "0x":
        return

    # Decode ABI-encoded string (skip first 64 bytes = offset, next 32 = length)
    try:
        hex_data = raw[2:]
        # ABI string: 32-byte offset + 32-byte length + data
        if len(hex_data) > 128:
            str_offset = int(hex_data[:64], 16) * 2
            str_len = int(hex_data[str_offset:str_offset+64], 16) * 2
            str_data = hex_data[str_offset+64:str_offset+64+str_len]
            token_uri = bytes.fromhex(str_data).decode(errors="replace")

            is_centralized = any(re.search(p, token_uri) for p in CENTRALIZED_URI_PATTERNS)
            is_decentralized = any(re.search(p, token_uri) for p in DECENTRALIZED_URI_PATTERNS)

            if is_centralized and not is_decentralized:
                finding("HIGH",
                        "NFT metadata stored on centralized server (takedown/manipulation risk)",
                        contract_address,
                        f"tokenURI(1) = {token_uri[:100]}",
                        "Centralized metadata can be changed/removed by server owner")
            elif is_decentralized:
                finding("LOW",
                        "NFT metadata on IPFS/Arweave — verify immutability",
                        contract_address,
                        f"tokenURI(1) = {token_uri[:100]}",
                        "IPFS content can be unpinned; check for frozen metadata")
            else:
                finding("MEDIUM",
                        f"NFT tokenURI pattern unclear: {token_uri[:60]}",
                        contract_address, f"tokenURI: {token_uri[:100]}", "")
    except Exception:
        pass


# ─────────────────────────────────────────────────────────
# Cross-Chain Bridge Validation
# ─────────────────────────────────────────────────────────

BRIDGE_FUNCTION_PATTERNS = [
    "bridge", "relay", "deposit", "withdraw", "claim",
    "executeMessage", "processMessage", "finalizeDeposit",
    "relayMessage", "bridgeERC20", "bridgeETH",
]

MSG_SENDER_PATTERNS = [
    r"msg\.sender",
    r"_sender",
    r"require.*msg\.sender",
]


def analyze_bridge_abi(abi: list, contract_address: str):
    """
    Look for bridge patterns and flag missing msg.sender validation.
    """
    for fn in abi:
        if fn.get("type") != "function":
            continue
        name = fn.get("name", "")
        if any(pat.lower() in name.lower() for pat in BRIDGE_FUNCTION_PATTERNS):
            inputs = fn.get("inputs", [])
            input_names = [i.get("name", "") for i in inputs]

            # Check for _sender or from parameter (passed by caller vs. verified)
            has_sender_param = any("sender" in n.lower() or "from" in n.lower()
                                   for n in input_names)
            if has_sender_param:
                finding("HIGH",
                        f"Bridge function '{name}' takes sender as parameter — verify auth",
                        contract_address,
                        f"Input: {input_names} — if _sender is not validated, replay/spoof possible",
                        "Missing msg.sender check in bridge receiver = cross-chain message replay")
            else:
                finding("MEDIUM",
                        f"Bridge function '{name}' detected — verify message replay protection",
                        contract_address,
                        f"Check: nonce/messageId used, processedMessages mapping exists",
                        "Bridge functions must prevent double-spend via processed message set")


# ─────────────────────────────────────────────────────────
# Infura/Alchemy Key Scope Abuse
# ─────────────────────────────────────────────────────────

RPC_KEY_PATTERNS = {
    "infura": re.compile(r'infura\.io/v3/([a-f0-9]{32})', re.IGNORECASE),
    "alchemy": re.compile(r'alchemy\.com/v2/([A-Za-z0-9_-]{30,})', re.IGNORECASE),
    "quicknode": re.compile(r'quiknode\.pro/([a-f0-9]{64})', re.IGNORECASE),
}

DANGEROUS_RPC_METHODS = [
    "eth_sendRawTransaction",
    "eth_sign",
    "personal_sign",
    "eth_signTransaction",
    "wallet_addEthereumChain",
    "wallet_switchEthereumChain",
]


def test_rpc_key_scope(base_url: str, session):
    """
    Find RPC keys in JS bundles and test if they allow eth_sendRawTransaction.
    """
    print(f"\033[1;35m[*] RPC key scope: {base_url}\033[0m")

    # Crawl for JS files
    r = None
    try:
        r = session.get(base_url, verify=False, timeout=8)
    except Exception:
        return

    if not r:
        return

    js_files = re.findall(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', r.text)
    js_files += ["/static/js/main.chunk.js", "/app.js", "/bundle.js", "/main.js"]

    all_keys = {}  # provider → list of (key, url)

    for js_path in js_files[:15]:
        js_url = urljoin(base_url, js_path.split("?")[0])
        try:
            rjs = session.get(js_url, verify=False, timeout=8)
            if rjs.status_code != 200:
                continue
            js_text = rjs.text
        except Exception:
            continue

        for provider, pattern in RPC_KEY_PATTERNS.items():
            matches = pattern.findall(js_text)
            for key in matches:
                all_keys.setdefault(provider, []).append((key, js_url))

    # Test found keys
    for provider, entries in all_keys.items():
        for key, source_url in entries[:3]:
            rpc_url = None
            if provider == "infura":
                rpc_url = f"https://mainnet.infura.io/v3/{key}"
            elif provider == "alchemy":
                rpc_url = f"https://eth-mainnet.g.alchemy.com/v2/{key}"

            if not rpc_url:
                continue

            finding("HIGH", f"{provider.title()} key found in JS: {key[:8]}...",
                    source_url, f"Key: {key}", f"RPC endpoint: {rpc_url}")

            # Test if key allows dangerous methods
            for method in DANGEROUS_RPC_METHODS[:2]:
                result = rpc_call(rpc_url, method,
                                  ["0x0000000000000000000000000000000000000000"],
                                  session)
                if result:
                    error = result.get("error", {})
                    error_msg = error.get("message", "") if isinstance(error, dict) else str(error)
                    if "unauthorized" in error_msg.lower() or "not allowed" in error_msg.lower():
                        finding("LOW",
                                f"{provider.title()} key: {method} restricted (good)",
                                rpc_url, f"Method: {method}", error_msg)
                    elif "result" in result:
                        finding("CRITICAL",
                                f"{provider.title()} key allows {method}!",
                                rpc_url,
                                f"Key {key[:8]}... has unrestricted scope",
                                str(result.get("result", ""))[:200])
                    else:
                        # Method not explicitly blocked
                        finding("MEDIUM",
                                f"{provider.title()} key: {method} not explicitly blocked",
                                rpc_url, f"Response: {str(result)[:100]}", "")


# ─────────────────────────────────────────────────────────
# Front-Running Surface Identification
# ─────────────────────────────────────────────────────────

FRONTRUN_PATTERNS = [
    "swap", "mint", "buy", "sell", "bid", "auction",
    "reveal", "commit", "reveal", "lottery", "claim",
    "settle", "liquidate", "arbitrage",
]

SANDWICH_PATTERNS = ["swapExactTokensForTokens", "swapTokensForExactTokens",
                      "swapExactETHForTokens", "swapETHForExactTokens",
                      "exactInput", "exactOutput"]


def identify_frontrun_surface(abi: list, contract_address: str):
    """Identify functions susceptible to front-running."""
    for fn in abi:
        if fn.get("type") != "function":
            continue
        name = fn.get("name", "")

        if any(pat.lower() in name.lower() for pat in FRONTRUN_PATTERNS):
            inputs = fn.get("inputs", [])
            input_names = [i.get("name", "") for i in inputs]

            # Sandwich attack if no slippage/deadline
            has_deadline = any("deadline" in n.lower() for n in input_names)
            has_slippage = any(x in " ".join(input_names).lower()
                               for x in ["minamount", "amountoutmin", "slippage"])

            if name in SANDWICH_PATTERNS or any(p.lower() in name.lower()
                                                 for p in ["swap", "trade", "exchange"]):
                if not has_deadline:
                    finding("HIGH",
                            f"Swap function without deadline: {name}",
                            contract_address,
                            "No deadline parameter — sandwich attack via transaction delay",
                            "MEV bots can sandwich transactions without deadline")
                if not has_slippage:
                    finding("HIGH",
                            f"Swap function without slippage: {name}",
                            contract_address,
                            "No minAmountOut/slippage parameter",
                            "Zero slippage tolerance allows maximal sandwich extraction")

            if any(p.lower() in name.lower() for p in ["commit", "reveal"]):
                finding("MEDIUM",
                        f"Commit-reveal scheme: {name} — verify blinding",
                        contract_address,
                        "Commit-reveal is front-run resistant only with proper salt/blinding",
                        "Verify: commit = keccak256(abi.encode(value, salt))")


# ─────────────────────────────────────────────────────────
# Dangerous ABI Patterns (Extended)
# ─────────────────────────────────────────────────────────

DANGEROUS_SELECTORS = {
    "0xff": "selfdestruct — contract can be destroyed",
    "0x4a39dc06": "safeTransferFrom (batch) — ERC-1155",
    "0x60806040": "creation bytecode pattern",
}

DANGEROUS_ABI_PATTERNS = {
    "selfdestruct":    ("CRITICAL", "selfdestruct present — contract can be permanently destroyed"),
    "delegatecall":    ("CRITICAL", "delegatecall — if target address is user-controlled, full exploit possible"),
    "suicide":         ("CRITICAL", "suicide (deprecated selfdestruct alias)"),
    "tx.origin":       ("HIGH",     "tx.origin authentication — phishing bypass possible"),
    "assembly":        ("MEDIUM",   "inline assembly — manual audit required"),
}


def analyze_dangerous_abi_patterns(abi: list, contract_address: str, bytecode: str = ""):
    """Check ABI and optional bytecode for dangerous patterns."""
    function_names = [f.get("name", "") for f in abi if f.get("type") == "function"]

    for fn_name, (sev, desc) in DANGEROUS_ABI_PATTERNS.items():
        for abi_name in function_names:
            if fn_name.lower() in abi_name.lower():
                finding(sev, f"Dangerous function in ABI: {abi_name}",
                        contract_address, desc, f"ABI function: {abi_name}")

    # Check for ownership functions
    ownership_fns = ["transferOwnership", "renounceOwnership",
                     "setOwner", "changeOwner"]
    for fn_name in ownership_fns:
        if fn_name in function_names:
            finding("MEDIUM",
                    f"Ownership function: {fn_name}",
                    contract_address,
                    "Track ownership transfer events; check for multisig or timelock",
                    f"If {fn_name}(attacker_address) succeeds, full contract takeover")

    # Check for upgradeable without timelock
    upgrade_fns = ["upgradeTo", "upgradeToAndCall", "_upgrade",
                   "setImplementation"]
    for fn_name in upgrade_fns:
        if fn_name in function_names:
            finding("CRITICAL",
                    f"Upgrade function without visible timelock: {fn_name}",
                    contract_address,
                    "Instant upgrade without timelock is centralization risk",
                    f"If owner key compromised, {fn_name} replaces contract logic immediately")


# ─────────────────────────────────────────────────────────
# Scan ABI from Etherscan / RPC
# ─────────────────────────────────────────────────────────

ETHERSCAN_API = "https://api.etherscan.io/api"


def fetch_abi_etherscan(contract_address: str, api_key: str = "YourApiKeyToken") -> Optional[list]:
    """Fetch verified ABI from Etherscan."""
    try:
        r = requests.get(ETHERSCAN_API, params={
            "module": "contract",
            "action": "getabi",
            "address": contract_address,
            "apikey": api_key,
        }, timeout=10)
        data = r.json()
        if data.get("status") == "1":
            return json.loads(data["result"])
    except Exception:
        pass
    return None


def fetch_abi_from_rpc(contract_address: str, rpc_url: str, session) -> Optional[str]:
    """Fetch contract bytecode from RPC (ABI not directly available from RPC)."""
    result = rpc_call(rpc_url, "eth_getCode", [contract_address, "latest"], session)
    if result:
        return result.get("result")
    return None


# ─────────────────────────────────────────────────────────
# Full Contract Audit
# ─────────────────────────────────────────────────────────

def audit_contract(contract_address: str, rpc_url: str, session,
                   etherscan_api_key: str = None, holder: str = None,
                   spender: str = None):
    """Full audit of a single contract."""
    print(f"\033[1;35m[*] Contract audit: {contract_address}\033[0m")

    # Skip null/dummy addresses
    if _is_null_or_dummy_address(contract_address):
        print(f"   [-] {contract_address} is a known null/dummy address — skip")
        return

    # Skip addresses with no deployed bytecode
    try:
        code = fetch_abi_from_rpc(contract_address, rpc_url, session)
        if not code or code == "0x":
            print(f"   [-] {contract_address} has no bytecode on {rpc_url} — skip")
            return
    except Exception:
        pass

    # Normalize address
    if not contract_address.startswith("0x"):
        contract_address = "0x" + contract_address

    # Fetch ABI
    abi = None
    if etherscan_api_key:
        abi = fetch_abi_etherscan(contract_address, etherscan_api_key)

    if not abi:
        # Try fetching from common proxy ABIs (minimal ERC-20 ABI)
        abi = [
            {"type": "function", "name": "approve",
             "inputs": [{"name": "spender", "type": "address"},
                        {"name": "amount", "type": "uint256"}],
             "stateMutability": "nonpayable"},
            {"type": "function", "name": "transferFrom",
             "inputs": [{"name": "from", "type": "address"},
                        {"name": "to", "type": "address"},
                        {"name": "amount", "type": "uint256"}],
             "stateMutability": "nonpayable"},
        ]
        print("   [!] No ABI fetched — using minimal probe ABI")

    # Run all checks
    analyze_abi_for_approve_griefing(abi, contract_address, rpc_url)
    test_permit_phishing_surface(abi, contract_address, rpc_url, session)
    test_multicall_reentrancy(abi, contract_address, rpc_url, session)
    test_nft_metadata_centralization(abi, contract_address, rpc_url, session)
    analyze_bridge_abi(abi, contract_address)
    test_safe_slot0_implementation(contract_address, rpc_url, session)
    test_erc4337_entrypoint(abi, contract_address)
    test_erc1271_domain_separation(contract_address, rpc_url, session)
    identify_frontrun_surface(abi, contract_address)
    analyze_dangerous_abi_patterns(abi, contract_address)
    # Deterministic on-chain state: EIP-1967 slots, Chainlink health, access
    # control, and configured allowance checks. Read-only eth_call/storage.
    onchain_depth.audit_onchain(contract_address, rpc_url, session,
                                holder=holder, spender=spender)


# ─────────────────────────────────────────────────────────
# Scan Web App for Contract Addresses
# ─────────────────────────────────────────────────────────


# Well-known null / zero / dummy addresses that appear in every test
DUMMY_ADDRESSES = {
    "0x" + "0" * 40,
    "0x" + "0" * 39 + "1",       # common "first account" placeholder
    "0x" + "f" * 40,
    "0x" + "e" * 40,
    "0x000000000000000000000000000000000000dead",
    "0x0000000000000000000000000000000000000001",
}

def _is_null_or_dummy_address(addr):
    return addr.lower() in {a.lower() for a in DUMMY_ADDRESSES}

ETH_ADDRESS_PATTERN = re.compile(r'\b0x[a-fA-F0-9]{40}\b')
DEPRECATED_TESTNET_PATTERNS = [
    r'ropsten', r'kovan', r'rinkeby', r'goerli',  # deprecated testnets in prod
]


def scan_js_for_contracts(base_url: str, session) -> List[str]:
    """Find Ethereum contract addresses in JS bundles."""
    addresses = set()
    try:
        r = session.get(base_url, verify=False, timeout=8)
    except Exception:
        return []

    js_files = re.findall(r'src=["\']([^"\']+\.js)["\']', r.text)
    js_files += ["/static/js/main.chunk.js", "/app.js", "/bundle.js"]

    for js_path in js_files[:10]:
        js_url = urljoin(base_url, js_path.split("?")[0])
        try:
            rjs = session.get(js_url, verify=False, timeout=8)
            if rjs.status_code != 200:
                continue
            js_text = rjs.text

            # Find addresses
            for addr in ETH_ADDRESS_PATTERN.findall(js_text):
                addresses.add(addr)

            # Check for deprecated testnet references
            for pattern in DEPRECATED_TESTNET_PATTERNS:
                if re.search(pattern, js_text, re.IGNORECASE):
                    finding("MEDIUM",
                            f"Deprecated testnet reference in JS: {pattern}",
                            js_url,
                            f"Pattern '{pattern}' found — may indicate test/deprecated config",
                            "")
        except Exception:
            pass

    if addresses:
        print(f"   [+] Found {len(addresses)} contract addresses in JS bundles")
    return list(addresses)


# ─────────────────────────────────────────────────────────
# Main runner
# ─────────────────────────────────────────────────────────

def run(targets: List[str], auth_token: str = None,
        rpc_url: str = "https://cloudflare-eth.com",
        contract_addresses: List[str] = None,
        etherscan_api_key: str = None, holder: str = None,
        spender: str = None, **_):

    FINDINGS.clear()
    onchain_depth.FINDINGS.clear()
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    for base_url in targets:
        ok, reason = probe_reachable(session, base_url)
        if not ok:
            unreachable_report(__name__, base_url, reason)
            continue

        print(f"\n\033[1;35m[*] DeFi Advanced → {base_url}\033[0m")

        # Find RPC endpoints
        rpc_endpoints = []
        for path in ["/rpc", "/api/rpc", "/eth", "/json-rpc", "/api/eth"]:
            url = urljoin(base_url, path)
            result = rpc_call(url, "eth_blockNumber", session=session)
            if result and result.get("result"):
                rpc_endpoints.append(url)
                print(f"   [+] RPC at: {url}")

        if rpc_url:
            rpc_endpoints.append(rpc_url)

        primary_rpc = rpc_endpoints[0] if rpc_endpoints else rpc_url

        # Scan JS for contract addresses
        found_addresses = scan_js_for_contracts(base_url, session)
        all_addresses = list(set((contract_addresses or []) + found_addresses))

        # Test RPC key scope
        test_rpc_key_scope(base_url, session)

        # Audit each contract
        for addr in all_addresses[:10]:
            audit_contract(addr, primary_rpc, session, etherscan_api_key,
                           holder=holder, spender=spender)

    for item in onchain_depth.FINDINGS:
        finding(item.get("severity", "INFO"), item.get("title", ""),
                item.get("url", ""), item.get("detail", ""),
                item.get("evidence", ""))
    return FINDINGS


if __name__ == "__main__":
    targets = sys.argv[1:] or ["http://localhost:3000"]
    results = run(targets)
    print(f"\n[+] {len(results)} findings")
# ─────────────────────────────────────────────────────────
# False-positive suppression for secret scanning
# ─────────────────────────────────────────────────────────

KNOWN_CRYPTO_CONSTANTS = {
    # secp256k1
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
    "7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee",
    # P-256 (including a = p - 3 variants)
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
    "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    # P-384 / P-521
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf",
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a",
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38",
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0",
    "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1",
    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d",
    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e",
    # Ed25519 / Curve25519
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
    "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec",
    "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3",
    "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a",
    "6666666666666666666666666666666666666666666666666666666666666658",
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    # Test vectors / ERC-165 / zero
    "6492649264926492649264926492649264926492649264926492649264926492",
    "8010801080108010801080108010801080108010801080108010801080108010",
    "5792579257925792579257925792579257925792579257925792579257925792",
    "7aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "fffffffffffffffffffffffffffffff000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000020",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "01ffc9a79061b923000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
}

EVM_BYTECODE_PREFIXES = (
    "6080604052", "6080604052348015", "6080604052348015600e",
    "6080604052348015610010", "608060405260043610", "6080604052600080",
)

BIP39_WORDS = {
    "abandon","ability","able","about","above","absent","absorb","abstract",
    "absurd","abuse","access","accident","account","accuse","achieve","acid",
    "acoustic","acquire","across","act","action","actor","actress","actual",
    "adapt","add","addict","address","adjust","admit","adult","advance",
}

def _normalize_hex(hex_str):
    s = hex_str.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s

def _is_evm_bytecode(hex_str):
    s = _normalize_hex(hex_str)
    return any(s.startswith(p) for p in EVM_BYTECODE_PREFIXES)

def _is_known_crypto_constant(hex_str):
    return _normalize_hex(hex_str) in KNOWN_CRYPTO_CONSTANTS

def _is_bip39_wordlist_line(text):
    import re as _re
    m = _re.match(r"^\s*\(\s*['\"]([a-z]+)['\"]\s*,\s*['\"]([a-z]+)['\"]\s*\)", text)
    if not m:
        return False
    return m.group(1) in BIP39_WORDS and m.group(2) in BIP39_WORDS

def _is_real_mnemonic(text):
    words = text.strip().split()
    if len(words) not in (12, 15, 18, 21, 24):
        return False
    return all(w.lower() in BIP39_WORDS for w in words)

def is_false_positive_secret(match):
    s = _normalize_hex(match)
    if len(s) != 64:
        return False
    if _is_known_crypto_constant(s):
        return True
    if _is_evm_bytecode(s):
        return True
    if len(set(s)) <= 2:
        return True
    return False


# ─────────────────────────────────────────────────────────
# Safe slot-0 / ERC-4337 / ERC-1271 checks
# ─────────────────────────────────────────────────────────
SAFE_SLOT0 = "0x0"
SAFE_GET_THRESHOLD = "0xe75235b8"
SAFE_NONCE = "0xaffed0e0"
EIP712_DOMAIN = "0x84b0196e"
SEL_ERC1271 = "1626ba7e"  # isValidSignature(bytes32,bytes)

def test_safe_slot0_implementation(contract_address, rpc_url, session):
    raw = rpc_call(rpc_url, "eth_getStorageAt",
                   [contract_address, SAFE_SLOT0, "latest"], session)
    if not raw or not raw.get("result") or raw["result"] == "0x" + "0"*64:
        return
    slot0 = "0x" + raw["result"][-40:]
    if slot0.lower() == "0x" + "0"*40:
        return
    thr = rpc_call(rpc_url, "eth_call",
                   [{"to": contract_address, "data": SAFE_GET_THRESHOLD}, "latest"], session)
    nonce = rpc_call(rpc_url, "eth_call",
                     [{"to": contract_address, "data": SAFE_NONCE}, "latest"], session)
    if thr and thr.get("result", "0x") not in ("0x", "") and \
       nonce and nonce.get("result", "0x") != "0x":
        finding("HIGH",
                "Safe-style proxy: masterCopy at slot 0 — delegatecall can overwrite implementation",
                contract_address, f"slot0 impl={slot0}",
                "If a signer is tricked into operation=1 (delegatecall), slot 0 can be SSTORE'd.")

def test_erc4337_entrypoint(abi, contract_address):
    fns = {f.get("name") for f in abi if f.get("type") == "function"}
    for name in ("execute", "executeBatch", "executeUserOp"):
        if name in fns:
            finding("HIGH",
                    f"ERC-4337 {name}() present — verify msg.sender == EntryPoint",
                    contract_address,
                    "If execute() is externally callable, the account can be drained.",
                    "Bind all gas fields into the signed payload.")

def _contract_implements_erc1271(contract_address, rpc_url, session):
    """True only if runtime code actually exposes isValidSignature(bytes32,bytes).

    Plain tokens, vaults and pools have no ERC-1271 entrypoint, so flagging
    them for a missing eip712Domain() is a false positive. Follow an EIP-1967
    proxy implementation once when the selector is not in the proxy itself.
    """
    raw = rpc_call(rpc_url, "eth_getCode", [contract_address, "latest"], session)
    runtime = (raw or {}).get("result", "") or ""
    if not runtime or runtime in ("0x", "0x0"):
        return False
    if SEL_ERC1271 in runtime.lower():
        return True
    impl_slot = getattr(onchain_depth, "IMPLEMENTATION_SLOT", None)
    if impl_slot:
        impl = onchain_depth.get_storage(rpc_url, contract_address, impl_slot, session)
        if impl and impl != "0x" + "0" * 64:
            impl_addr = "0x" + impl[-40:]
            raw = rpc_call(rpc_url, "eth_getCode", [impl_addr, "latest"], session)
            impl_code = (raw or {}).get("result", "") or ""
            return SEL_ERC1271 in impl_code.lower()
    return False


def test_erc1271_domain_separation(contract_address, rpc_url, session):
    # Scope: only actual ERC-1271 implementers. Without this guard, every
    # plain contract (ERC-20, pool, vault) was flagged because calling the
    # absent eip712Domain() selector returns empty data.
    if not _contract_implements_erc1271(contract_address, rpc_url, session):
        return
    ds = rpc_call(rpc_url, "eth_call",
                  [{"to": contract_address, "data": EIP712_DOMAIN}, "latest"], session)
    if not ds or ds.get("result", "0x") == "0x":
        finding("MEDIUM",
                "ERC-1271 contract has no eip712Domain() — verify replay protection",
                contract_address, "ERC-1271 present but no 0x84b0196e response",
                "Hashing without verifyingContract/chainId enables replay.")
        return
    finding("HIGH",
            "ERC-1271 isValidSignature present — verify domain includes verifyingContract + chainId",
            contract_address, "eip712Domain() responds", "Inspect returned fields.")
