#!/usr/bin/env python3
"""defi_depth.py - read-only on-chain state audit.

Deterministic, non-state-changing checks over JSON-RPC. No transaction is
signed or sent; every probe is ``eth_call`` / ``eth_getStorageAt`` /
``eth_getCode`` / a read-only RPC method.

Checks:
  * JSON-RPC exposure: chain id, client, unlocked accounts, enabled namespaces
  * EIP-1967 proxy: implementation / admin / beacon slots, code-at-target
  * Chainlink aggregator health: latestRoundData (zero, stale, unanswered)
  * Access control: owner / paused / pendingOwner / multisig owners+threshold
  * ERC-20 allowance: infinite approval for a configured holder/spender
  * Oracle discovery: oracle()/aggregator() targets, then health-check them
"""
from __future__ import annotations

import os
import time
from typing import List, Optional

import requests

requests.packages.urllib3.disable_warnings()

FINDINGS = []

ZERO_ADDRESS = "0x" + "0" * 40
MAX_UINT256 = (1 << 256) - 1

# EIP-1967 slots
IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"

# 4-byte selectors
SEL_LATEST_ROUND_DATA = "0xfeaf968c"
SEL_DECIMALS = "0x313ce567"
SEL_DESCRIPTION = "0x7284e416"
SEL_OWNER = "0x8da5cb5b"
SEL_PAUSED = "0x5c975abb"
SEL_PENDING_OWNER = "0xe30c3978"
SEL_ADMIN = "0xf851a440"
SEL_GET_OWNERS = "0xa0e67e2b"
SEL_THRESHOLD = "0x42cde4e0"
SEL_IMPLEMENTATION = "0x5c60da1b"
SEL_ALLOWANCE = "0xdd62ed3e"
SEL_TOTAL_SUPPLY = "0x18160ddd"
SEL_SYMBOL = "0x95d89b41"
SEL_ORACLE = "0x7dc0d1d0"
SEL_AGGREGATOR = "0x245a7bfc"
# ERC-4626 / vault first-deposit surface
SEL_ASSET = "0x38d52e0f"
SEL_UNDERLYING = "0x6f307dc3"
SEL_DEPOSIT = "0xb6b55f25"       # deposit(uint256)
SEL_DEPOSIT2 = "0x6e553f65"      # deposit(uint256,address)
SEL_MINT = "0xa0712d68"          # mint(uint256)
SEL_CONVERT_TO_SHARES = "0xc6e6f592"  # convertToShares(uint256)

DEFAULT_MAX_ORACLE_AGE = 3600


def finding(severity, title, url, detail="", evidence=""):
    out = {"module": "defi_advanced", "severity": severity, "title": title,
           "url": url, "detail": detail, "evidence": evidence[:500]}
    FINDINGS.append(out)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   {url}")
    if evidence:
        print(f"   {evidence[:150]}")


# ─────────────────────────────────────────────────────────
# JSON-RPC + ABI helpers
# ─────────────────────────────────────────────────────────

def rpc_call(rpc_url: str, method: str, params=None, session=None,
             timeout=10) -> Optional[dict]:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method,
               "params": params or []}
    session = session or requests.Session()
    try:
        response = session.post(rpc_url, json=payload, verify=False,
                                timeout=timeout)
        return response.json()
    except Exception:
        return None


def eth_call(rpc_url, to, data, session, timeout=10):
    """Return ABI hex without 0x, or None on revert/error."""
    result = rpc_call(rpc_url, "eth_call",
                      [{"to": to, "data": data}, "latest"], session, timeout)
    if not result or not isinstance(result.get("result"), str):
        return None
    value = result["result"]
    if not value.startswith("0x") or len(value) <= 2:
        return None
    return value[2:]


def get_code(rpc_url, address, session):
    result = rpc_call(rpc_url, "eth_getCode", [address, "latest"], session)
    if not result or not isinstance(result.get("result"), str):
        return None
    return result["result"]


def get_storage(rpc_url, address, slot, session):
    result = rpc_call(rpc_url, "eth_getStorageAt", [address, slot, "latest"],
                      session)
    if not result or not isinstance(result.get("result"), str):
        return None
    return result["result"]


def _word(hexdata, index):
    chunk = hexdata[index * 64:(index + 1) * 64]
    return int(chunk, 16) if len(chunk) == 64 else None


def _address_word(hexdata, index=0):
    chunk = hexdata[index * 64:(index + 1) * 64]
    if len(chunk) != 64:
        return None
    return "0x" + chunk[24:64]


def _decode_string(hexdata):
    if not hexdata or len(hexdata) < 128:
        return None
    offset = _word(hexdata, 0)
    if offset is None:
        return None
    start = offset * 2
    length = _word(hexdata, offset // 32) if start % 64 == 0 else None
    if length is None:
        length = int(hexdata[start:start + 64] or "0", 16)
    raw = bytes.fromhex(hexdata[start + 64:start + 64 + length * 2])
    try:
        return raw.decode(errors="replace")
    except Exception:
        return None


def _decode_address_array(hexdata):
    if not hexdata or len(hexdata) < 128:
        return []
    offset = _word(hexdata, 0)
    if offset is None:
        return []
    start = offset * 2
    length = int(hexdata[start:start + 64] or "0", 16)
    out = []
    for index in range(min(length, 20)):
        chunk = hexdata[start + 64 + index * 64:start + 128 + index * 64]
        if len(chunk) == 64:
            out.append("0x" + chunk[24:64])
    return out


def _pad_address(address):
    return str(address).lower().replace("0x", "").rjust(64, "0")


def _is_zero(address):
    return not address or int(address, 16) == 0


# ─────────────────────────────────────────────────────────
# JSON-RPC exposure (read-only)
# ─────────────────────────────────────────────────────────

def check_rpc_exposure(rpc_url, session):
    print(f"\033[1;35m[*] RPC exposure: {rpc_url}\033[0m")
    chain = rpc_call(rpc_url, "eth_chainId", session=session)
    if not chain or "result" not in chain:
        return False
    client = rpc_call(rpc_url, "web3_clientVersion", session=session) or {}
    accounts = rpc_call(rpc_url, "eth_accounts", session=session) or {}
    modules = rpc_call(rpc_url, "rpc_modules", session=session) or {}

    evidence = f"chainId={chain.get('result')} client={client.get('result')}"
    unlocked = accounts.get("result") or []
    if isinstance(unlocked, list) and unlocked:
        finding("HIGH", "JSON-RPC exposes unlocked accounts",
                rpc_url, "eth_accounts returned account addresses",
                f"{evidence} accounts={unlocked[:5]}")

    namespaces = modules.get("result") or {}
    if isinstance(namespaces, dict):
        risky = sorted(set(namespaces) & {"admin", "personal", "debug",
                                          "miner", "txpool"})
        if risky:
            finding("HIGH", "JSON-RPC exposes privileged namespaces",
                    rpc_url, f"enabled namespaces: {risky}",
                    f"{evidence} modules={sorted(namespaces)}")
    return True


# ─────────────────────────────────────────────────────────
# EIP-1967 proxy
# ─────────────────────────────────────────────────────────

def check_proxy(address, rpc_url, session):
    """Return {'implementation', 'admin', 'beacon'} and report findings."""
    state = {}
    implementation = get_storage(rpc_url, address, IMPLEMENTATION_SLOT, session)
    admin = get_storage(rpc_url, address, ADMIN_SLOT, session)
    beacon = get_storage(rpc_url, address, BEACON_SLOT, session)

    impl_addr = None
    if implementation and implementation != "0x" + "0" * 64:
        impl_addr = "0x" + implementation[-40:]
        state["implementation"] = impl_addr
        code = get_code(rpc_url, impl_addr, session)
        if code in (None, "0x"):
            finding("HIGH", "Proxy implementation has no code",
                    address, f"EIP-1967 implementation {impl_addr} is empty",
                    "Broken or not-yet-initialized proxy")
        else:
            finding("MEDIUM", "EIP-1967 upgradeable proxy detected",
                    address, f"Implementation: {impl_addr}",
                    "Review upgrade authorization and storage layout")
    elif implementation == "0x" + "0" * 64:
        admin_addr = ("0x" + admin[-40:]
                      if admin and admin != "0x" + "0" * 64 else None)
        if admin_addr:
            finding("HIGH", "Uninitialized EIP-1967 proxy",
                    address, f"admin={admin_addr} but implementation is unset",
                    "Uninitialized proxies can be claimed by initialize()")

    if admin and admin != "0x" + "0" * 64:
        admin_addr = "0x" + admin[-40:]
        state["admin"] = admin_addr
        finding("INFO", "Proxy admin slot is populated",
                address, f"admin={admin_addr}",
                "Verify the admin is a multisig/timelock, not a single EOA")
    if beacon and beacon != "0x" + "0" * 64:
        beacon_addr = "0x" + beacon[-40:]
        state["beacon"] = beacon_addr
        code = get_code(rpc_url, beacon_addr, session)
        finding("MEDIUM" if code in (None, "0x") else "INFO",
                "EIP-1967 beacon proxy detected", address,
                f"beacon={beacon_addr}",
                "Beacon upgrades affect every proxy that points at it")
    return state


# ─────────────────────────────────────────────────────────
# Chainlink oracle health
# ─────────────────────────────────────────────────────────

def latest_round_data(address, rpc_url, session):
    data = eth_call(rpc_url, address, SEL_LATEST_ROUND_DATA, session)
    if not data or len(data) < 5 * 64:
        return None
    answer = _word(data, 1)
    if answer is not None and answer >= 1 << 255:
        answer -= 1 << 256
    return {
        "roundId": _word(data, 0),
        "answer": answer,
        "startedAt": _word(data, 2),
        "updatedAt": _word(data, 3),
        "answeredInRound": _word(data, 4),
    }


def check_oracle(address, rpc_url, session, max_age=None):
    """Return True when ``address`` behaves like a Chainlink aggregator."""
    round_data = latest_round_data(address, rpc_url, session)
    if not round_data:
        return False
    max_age = int(max_age or os.environ.get("DEFI_MAX_ORACLE_AGE",
                                            DEFAULT_MAX_ORACLE_AGE))
    description = eth_call(rpc_url, address, SEL_DESCRIPTION, session)
    decimals = eth_call(rpc_url, address, SEL_DECIMALS, session)
    label = _decode_string(description) if description else None
    precision = _word(decimals, 0) if decimals else None
    now = int(time.time())
    updated_at = round_data["updatedAt"] or 0
    age = now - updated_at if updated_at else None
    evidence = (f"description={label} decimals={precision} "
                f"answer={round_data['answer']} roundId={round_data['roundId']} "
                f"updatedAt={updated_at} age={age}s")
    url = f"{rpc_url}#{address}"

    if round_data["answer"] is not None and round_data["answer"] <= 0:
        finding("HIGH", "Chainlink oracle returned a non-positive answer",
                url, f"oracle={address}", evidence)
    if not updated_at:
        finding("HIGH", "Chainlink oracle has never been updated",
                url, f"oracle={address}", evidence)
    elif age is not None and age > max_age:
        finding("HIGH", "Chainlink oracle is stale",
                url, f"oracle={address} age={age}s > {max_age}s", evidence)
    if round_data["roundId"] == 0:
        finding("MEDIUM", "Chainlink oracle roundId is zero",
                url, f"oracle={address}", evidence)
    if (round_data["answeredInRound"] is not None
            and round_data["roundId"] is not None
            and round_data["answeredInRound"] < round_data["roundId"]):
        finding("MEDIUM", "Chainlink oracle round was not fully answered",
                url, f"oracle={address}",
                f"answeredInRound={round_data['answeredInRound']} "
                f"roundId={round_data['roundId']} | {evidence}")
    return True


def discover_oracles(address, rpc_url, session):
    found = set()
    for selector in (SEL_ORACLE, SEL_AGGREGATOR):
        data = eth_call(rpc_url, address, selector, session)
        if data and len(data) >= 64:
            candidate = _address_word(data, 0)
            if candidate and not _is_zero(candidate):
                found.add(candidate)
    return sorted(found)


# ─────────────────────────────────────────────────────────
# Access control surface
# ─────────────────────────────────────────────────────────

def check_access_control(address, rpc_url, session, upgradeable=False):
    data = eth_call(rpc_url, address, SEL_OWNER, session)
    if data and len(data) >= 64:
        owner = _address_word(data, 0)
        if owner and _is_zero(owner):
            finding("LOW", "Contract ownership renounced (zero address)",
                    address, "owner() returns 0x0", "")
        elif owner:
            code = get_code(rpc_url, owner, session)
            if code in (None, "0x") and upgradeable:
                finding("MEDIUM", "Upgradeable proxy controlled by a single EOA",
                        address, f"owner={owner} has no bytecode",
                        "A compromised EOA key can upgrade the implementation")
            elif code not in (None, "0x") and upgradeable:
                finding("INFO", "Upgradeable proxy owned by a contract",
                        address, f"owner={owner}", "Verify multisig threshold")

    paused = eth_call(rpc_url, address, SEL_PAUSED, session)
    if paused:
        value = _word(paused, 0)
        if value:
            finding("INFO", "Contract is currently paused", address,
                    "paused() returns true", "")

    pending = eth_call(rpc_url, address, SEL_PENDING_OWNER, session)
    if pending:
        pending_addr = _address_word(pending, 0)
        if pending_addr and not _is_zero(pending_addr):
            finding("INFO", "Ownership transfer pending", address,
                    f"pendingOwner={pending_addr}", "")

    owners = eth_call(rpc_url, address, SEL_GET_OWNERS, session)
    if owners:
        addresses = _decode_address_array(owners)
        if addresses:
            threshold = eth_call(rpc_url, address, SEL_THRESHOLD, session)
            needed = _word(threshold, 0) if threshold else None
            finding("INFO", "Multisig owner set detected", address,
                    f"owners={len(addresses)} threshold={needed}",
                    ", ".join(addresses[:8]))


def check_allowance(token, holder, spender, rpc_url, session):
    if not holder or not spender:
        return
    data = eth_call(rpc_url, token,
                    SEL_ALLOWANCE + _pad_address(holder) + _pad_address(spender),
                    session)
    if not data or len(data) < 64:
        return
    allowance = _word(data, 0)
    if allowance is None:
        return
    symbol_data = eth_call(rpc_url, token, SEL_SYMBOL, session)
    symbol = _decode_string(symbol_data) if symbol_data else None
    if allowance >= (1 << 255):
        finding("MEDIUM", "Infinite ERC-20 allowance",
                f"{rpc_url}#{token}",
                f"holder={holder} spender={spender} symbol={symbol}",
                f"allowance=2^256-1 (max uint256)")


# ─────────────────────────────────────────────────────────
# Orchestration
# ─────────────────────────────────────────────────────────

def check_unseeded_vault(address, rpc_url, session):
    """Read-only first-depositor candidate check for an empty vault.

    An empty vault that exposes an asset/underlying and a deposit/mint/
    convertToShares surface is the classic inflation target: a 1-wei first
    deposit plus a donation can make the next depositor mint zero shares.
    This emits a candidate; confirmation requires a fork PoC.
    """
    data = eth_call(rpc_url, address, SEL_TOTAL_SUPPLY, session)
    if not data or len(data) < 64:
        return False
    total = _word(data, 0)
    if total != 0:
        return False
    code = get_code(rpc_url, address, session)
    if not code or code in ("0x", "0x0"):
        return False
    body = code.lower()
    has_asset = SEL_ASSET[2:] in body or SEL_UNDERLYING[2:] in body
    has_deposit = any(
        sel[2:] in body for sel in
        (SEL_DEPOSIT, SEL_DEPOSIT2, SEL_MINT, SEL_CONVERT_TO_SHARES)
    )
    if not (has_asset and has_deposit):
        return False
    finding(
        "MEDIUM",
        "Unseeded vault: first-depositor inflation candidate",
        f"{rpc_url}#{address}",
        "totalSupply=0 with deposit/asset surfaces; test a 1-wei first "
        "deposit plus a donation on a fork before reporting.",
        f"totalSupply={total} asset_surface={has_asset} deposit_surface={has_deposit}",
    )
    return True


def audit_onchain(address, rpc_url, session, holder=None, spender=None,
                  max_age=None):
    if not address or not address.startswith("0x") or len(address) != 42:
        return
    code = get_code(rpc_url, address, session)
    if code in (None, "0x"):
        print(f"   [-] {address} has no bytecode — skip")
        return

    print(f"\033[1;35m[*] On-chain audit: {address}\033[0m")
    proxy = check_proxy(address, rpc_url, session)
    is_oracle = check_oracle(address, rpc_url, session, max_age)
    if not is_oracle:
        for oracle in discover_oracles(address, rpc_url, session)[:5]:
            check_oracle(oracle, rpc_url, session, max_age)
    check_access_control(address, rpc_url, session,
                         upgradeable=bool(proxy.get("implementation")))
    check_unseeded_vault(address, rpc_url, session)
    check_allowance(address, holder or os.environ.get("DEFI_HOLDER"),
                    spender or os.environ.get("DEFI_SPENDER"),
                    rpc_url, session)


def run(targets: List[str], auth_token: str = None, rpc_url: str = None,
        contract_addresses: List[str] = None, **_):
    FINDINGS.clear()
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    rpc_candidates = []
    if rpc_url:
        rpc_candidates.append(rpc_url)
    if os.environ.get("DEFI_RPC"):
        rpc_candidates.append(os.environ["DEFI_RPC"])
    for base_url in targets:
        for path in ("/rpc", "/api/rpc", "/json-rpc", "/eth"):
            rpc_candidates.append(base_url.rstrip("/") + path)

    addresses = list(contract_addresses or [])
    addresses += [a.strip() for a in
                  os.environ.get("DEFI_CONTRACTS", "").split(",") if a.strip()]

    seen_rpc = set()
    for rpc in rpc_candidates:
        if rpc in seen_rpc:
            continue
        seen_rpc.add(rpc)
        if check_rpc_exposure(rpc, session):
            for address in addresses[:10]:
                audit_onchain(address, rpc, session)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:] or ["http://localhost:8545"]))
