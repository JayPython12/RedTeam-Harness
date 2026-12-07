#!/usr/bin/env python3
"""
web3_wallet.py - offline EVM wallet/fixture utility (no network, no real funds)

Used to create throwaway identities for authorization/signature-replay tests and
to derive deterministic addresses for proofs. It never contacts a chain, never
signs a transaction for broadcast, and refuses to overwrite an existing key file
unless --force is passed.

Commands:
  generate --count 2 [--out wallets.json]
  derive --key 0x...
  create --sender 0x... --nonce 0
  create2 --sender 0x... --salt 0x... --init-code 0x...
  sign-typed --key 0x... --data eip712.json

Flash-loan/DeFi state simulation is intentionally not here: use the existing
`defi_poc` module with FORK_RPC + ALLOW_FOUNDRY=1, which has explicit financial
risk gating.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

try:
    from eth_account import Account
    from eth_account.messages import encode_typed_data
    from eth_utils import keccak, to_checksum_address
    import rlp
except Exception as exc:  # pragma: no cover
    print(f"web3_wallet: missing dependency: {exc}", file=sys.stderr)
    print("install with: pip install eth-account rlp", file=sys.stderr)
    sys.exit(2)

Account.enable_unaudited_hdwallet_features()


def generate(count=1):
    wallets = []
    for _ in range(max(1, count)):
        account = Account.create()
        wallets.append({"address": account.address,
                        "private_key": account.key.hex()})
    return wallets


def derive(private_key):
    account = Account.from_key(private_key)
    return account.address


def create_address(sender, nonce):
    sender_bytes = bytes.fromhex(sender[2:] if sender.startswith("0x") else sender)
    payload = rlp.encode([sender_bytes, int(nonce)])
    return to_checksum_address("0x" + keccak(payload)[12:].hex())


def create2_address(sender, salt, init_code):
    sender_bytes = bytes.fromhex(sender[2:] if sender.startswith("0x") else sender)
    salt_bytes = bytes.fromhex(salt[2:] if salt.startswith("0x") else salt)
    code_bytes = bytes.fromhex(init_code[2:] if init_code.startswith("0x")
                               else init_code)
    if len(salt_bytes) != 32:
        raise ValueError("salt must be 32 bytes")
    digest = keccak(b"\xff" + sender_bytes + salt_bytes + keccak(code_bytes))
    return to_checksum_address("0x" + digest[12:].hex())


def sign_typed(private_key, data):
    signed = Account.sign_typed_data(private_key, full_message=data)
    return {"signature": signed.signature.hex(),
            "message_hash": signed.message_hash.hex()}


def _write_private(path, wallets, force=False):
    target = Path(path)
    if target.exists() and not force:
        raise SystemExit(f"refusing to overwrite {target}; use --force")
    target.write_text(json.dumps(wallets, indent=2))
    os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline EVM wallet utility")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate")
    gen.add_argument("--count", type=int, default=1)
    gen.add_argument("--out")
    gen.add_argument("--force", action="store_true")

    der = sub.add_parser("derive")
    der.add_argument("--key", required=True)

    cre = sub.add_parser("create")
    cre.add_argument("--sender", required=True)
    cre.add_argument("--nonce", type=int, default=0)

    cre2 = sub.add_parser("create2")
    cre2.add_argument("--sender", required=True)
    cre2.add_argument("--salt", required=True)
    cre2.add_argument("--init-code", required=True)

    sig = sub.add_parser("sign-typed")
    sig.add_argument("--key", required=True)
    sig.add_argument("--data", required=True)

    args = parser.parse_args(argv)
    if args.command == "generate":
        wallets = generate(args.count)
        if args.out:
            path = _write_private(args.out, wallets, args.force)
            print(f"wrote {len(wallets)} throwaway wallet(s) to {path} "
                  f"(mode 0600)", file=sys.stderr)
        for wallet in wallets:
            print(wallet["address"])
        return 0
    if args.command == "derive":
        print(derive(args.key))
        return 0
    if args.command == "create":
        print(create_address(args.sender, args.nonce))
        return 0
    if args.command == "create2":
        print(create2_address(args.sender, args.salt, args.init_code))
        return 0
    if args.command == "sign-typed":
        data = json.load(open(args.data))
        print(json.dumps(sign_typed(args.key, data), indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
