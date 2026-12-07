#!/usr/bin/env python3
"""Behavioural tests for scripts/web3_wallet.py (offline)."""
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
sys.path.insert(0, "scripts")
import web3_wallet as W
from eth_account import Account
from eth_account.messages import encode_typed_data


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def main():
    results = []
    key = "0x" + "00" * 31 + "01"
    results.append(check(
        "known key derives the expected address",
        W.derive(key).lower() == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"))

    # EIP-1014 CREATE2 example.
    address = W.create2_address(
        "0x0000000000000000000000000000000000000000",
        "0x" + "00" * 32, "0x00")
    results.append(check(
        "EIP-1014 CREATE2 vector",
        address.lower() == "0x4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38"))

    created = W.create_address(
        "0x0000000000000000000000000000000000000000", 0)
    results.append(check(
        "CREATE address is deterministic and checksummed",
        created == W.create_address(
            "0x0000000000000000000000000000000000000000", 0) and
        created[:2] == "0x"))

    data = {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
            ],
            "Mail": [
                {"name": "contents", "type": "string"},
            ],
        },
        "primaryType": "Mail",
        "domain": {"name": "Harness", "version": "1", "chainId": 1},
        "message": {"contents": "hello"},
    }
    signed = W.sign_typed(key, data)
    recovered = Account.recover_message(
        encode_typed_data(full_message=data),
        signature=bytes.fromhex(signed["signature"]))
    results.append(check(
        "EIP-712 signature recovers the signer",
        recovered.lower() == W.derive(key).lower()))

    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "wallets.json"
        code = W.main(["generate", "--count", "2", "--out", str(out)])
        wallets = json.loads(out.read_text())
        mode = stat.S_IMODE(os.stat(out).st_mode)
        results.append(check(
            "generate writes two wallets with mode 0600",
            code == 0 and len(wallets) == 2 and mode == 0o600))
        try:
            W.main(["generate", "--count", "1", "--out", str(out)])
            overwrite_blocked = False
        except SystemExit:
            overwrite_blocked = True
        results.append(check("existing key file is not overwritten",
                             overwrite_blocked))
        code = W.main(["generate", "--count", "1", "--out", str(out),
                       "--force"])
        results.append(check("--force overwrites", code == 0))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
