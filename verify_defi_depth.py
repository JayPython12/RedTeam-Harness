#!/usr/bin/env python3
"""Behavioural tests for modules/defi_depth.py (read-only on-chain audit)."""
import contextlib
import io
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.defi_depth as D  # noqa: E402

captured = []
D.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url, detail))

ZERO = "0x" + "0" * 40
AGGREGATOR = "0x" + "a" * 40
PROXY = "0x" + "b" * 40
TOKEN = "0x" + "c" * 40
IMPL = "0x" + "d" * 40
OWNER = "0x" + "e" * 40
HOLDER = "0x" + "1" * 40
SPENDER = "0x" + "2" * 40
VAULT = "0x" + "f" * 40

SLOT_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
SLOT_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
SLOT_BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"

MODE = {"oracle": "healthy", "proxy": "normal", "allowance": "infinite",
        "accounts": [], "vault_supply": 0}


def word(value):
    return f"{value:064x}"


def addr_word(address):
    return address.lower().replace("0x", "").rjust(64, "0")


def abi_string(text):
    raw = text.encode().hex()
    length = len(text)
    return word(0x20) + word(length) + raw.ljust(((length + 31) // 32) * 64, "0")


def call_result(to, data):
    selector = data[:10]
    if to.lower() == AGGREGATOR.lower():
        if selector == "0xfeaf968c":
            if MODE["oracle"] == "stale":
                updated, answer, round_id = int(time.time()) - 7200, 0, 0
            else:
                updated, answer, round_id = int(time.time()) - 60, 2500 * 10**8, 5
            return word(round_id) + word(answer) + word(updated - 30) + \
                word(updated) + word(round_id)
        if selector == "0x7284e416":
            return abi_string("ETH / USD")
        if selector == "0x313ce567":
            return word(8)
        return "0x"
    if to.lower() == PROXY.lower():
        if selector == "0x8da5cb5b":
            return addr_word(OWNER)
        if selector == "0x5c975abb":
            return word(0)
        if selector == "0x7dc0d1d0":
            return addr_word(AGGREGATOR)
        return "0x"
    if to.lower() == TOKEN.lower():
        if selector == "0xdd62ed3e":
            return word((1 << 256) - 1)
        if selector == "0x95d89b41":
            return abi_string("TKN")
        return "0x"
    if to.lower() == VAULT.lower():
        if selector == "0x18160ddd":
            return word(MODE.get("vault_supply", 0))
        if selector in ("0x38d52e0f", "0x6f307dc3"):
            return addr_word(TOKEN)
        return "0x"
    return "0x"


def code_result(address):
    if MODE["proxy"] == "uninitialized" and address.lower() == PROXY.lower():
        return "0x6000"
    if address.lower() == VAULT.lower():
        # asset() + deposit(uint256) selectors embedded in runtime code
        return "0x6000600038d52e0f60006000b6b55f25"
    if address.lower() in (IMPL.lower(), PROXY.lower(), TOKEN.lower(),
                            AGGREGATOR.lower()):
        return "0x60006000"
    return "0x"


def storage_result(address, slot):
    if address.lower() != PROXY.lower():
        return "0x" + "0" * 64
    if slot == SLOT_IMPL:
        return "0x" + "0" * 64 if MODE["proxy"] == "uninitialized" \
            else "0x" + addr_word(IMPL)
    if slot == SLOT_ADMIN:
        return "0x" + addr_word(OWNER) if MODE["proxy"] == "uninitialized" \
            else "0x" + "0" * 64
    return "0x" + "0" * 64


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        method = payload.get("method")
        params = payload.get("params") or []
        result = None
        if method == "eth_chainId":
            result = "0x1"
        elif method == "web3_clientVersion":
            result = "test/v1.0"
        elif method == "eth_accounts":
            result = MODE["accounts"]
        elif method == "rpc_modules":
            result = {"eth": "1.0", "net": "1.0"}
            if MODE["accounts"]:
                result["personal"] = "1.0"
        elif method == "eth_getCode":
            result = code_result(params[0])
        elif method == "eth_getStorageAt":
            result = storage_result(params[0], params[1])
        elif method == "eth_call":
            result = call_result(params[0]["to"], params[0]["data"])
        if (isinstance(result, str) and result and
                method in ("eth_call", "eth_getCode", "eth_getStorageAt") and
                not result.startswith("0x")):
            result = "0x" + result
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_case(name, fn, check):
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/rpc"
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fn(url)
    except Exception as exc:  # noqa: BLE001
        print(f"  exception: {exc!r}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = []

    MODE.update({"oracle": "healthy", "proxy": "normal",
                 "allowance": "infinite", "accounts": []})
    results.append(run_case(
        "healthy oracle: no findings",
        lambda url: D.audit_onchain(AGGREGATOR, url, requests.Session()),
        lambda c: len(c) == 0))

    MODE.update({"oracle": "stale", "proxy": "normal",
                 "allowance": "infinite", "accounts": []})
    results.append(run_case(
        "stale/zero oracle: HIGH",
        lambda url: D.audit_onchain(AGGREGATOR, url, requests.Session()),
        lambda c: any(s == "HIGH" and "stale" in t.lower() for s, t, *_ in c) and
        any(s == "HIGH" and "non-positive" in t.lower() for s, t, *_ in c)))

    MODE.update({"oracle": "healthy", "proxy": "normal",
                 "allowance": "infinite", "accounts": []})
    results.append(run_case(
        "proxy with code + EOA owner",
        lambda url: D.audit_onchain(PROXY, url, requests.Session()),
        lambda c: any("upgradeable proxy detected" in t.lower() for _, t, *_ in c)
        and any("single eoa" in t.lower() for _, t, *_ in c)))

    MODE.update({"oracle": "healthy", "proxy": "normal",
                 "allowance": "infinite", "accounts": []})
    results.append(run_case(
        "infinite ERC-20 allowance",
        lambda url: D.audit_onchain(TOKEN, url, requests.Session(),
                                    holder=HOLDER, spender=SPENDER),
        lambda c: any("infinite erc-20 allowance" in t.lower()
                      for _, t, *_ in c)))

    MODE.update({"oracle": "healthy", "proxy": "normal",
                 "allowance": "infinite", "accounts": [], "vault_supply": 0})
    results.append(run_case(
        "unseeded vault: first-depositor candidate",
        lambda url: D.check_unseeded_vault(VAULT, url, requests.Session()),
        lambda c: any(s == "MEDIUM" and "first-depositor" in t.lower()
                      for s, t, *_ in c)))

    MODE.update({"oracle": "healthy", "proxy": "normal",
                 "allowance": "infinite", "accounts": [], "vault_supply": 1})
    results.append(run_case(
        "funded vault: no first-depositor finding",
        lambda url: D.check_unseeded_vault(VAULT, url, requests.Session()),
        lambda c: len(c) == 0))

    MODE.update({"oracle": "healthy", "proxy": "uninitialized",
                 "allowance": "infinite", "accounts": []})
    results.append(run_case(
        "uninitialized proxy slot",
        lambda url: D.audit_onchain(PROXY, url, requests.Session()),
        lambda c: any(s == "HIGH" and "uninitialized" in t.lower()
                      for s, t, *_ in c)))

    MODE.update({"oracle": "healthy", "proxy": "normal",
                 "allowance": "infinite",
                 "accounts": ["0x" + "9" * 40]})
    results.append(run_case(
        "RPC exposes unlocked accounts + personal namespace",
        lambda url: D.check_rpc_exposure(url, requests.Session()),
        lambda c: any("unlocked accounts" in t.lower() for _, t, *_ in c)
        and any("privileged namespaces" in t.lower() for _, t, *_ in c)))

    MODE.update({"oracle": "stale", "proxy": "normal",
                 "allowance": "finite", "accounts": []})
    results.append(run_case(
        "oracle discovered from contract oracle()",
        lambda url: D.audit_onchain(PROXY, url, requests.Session()),
        lambda c: any("stale" in t.lower() and AGGREGATOR in url
                      for _, t, url, *_ in c)))

    def integration(url):
        import modules.defi_advanced as DA
        MODE["oracle"] = "stale"
        DA.FINDINGS.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            DA.audit_contract(AGGREGATOR, url, requests.Session())

    results.append(run_case(
        "defi_advanced.audit_contract runs on-chain depth checks",
        integration,
        lambda c: any("stale" in t.lower() for _, t, *_ in c)))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
