#!/usr/bin/env python3
"""Behavioural tests for the generic signing layer."""
import hashlib
import hmac
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import signing as S  # noqa: E402
import requests  # noqa: E402


SECRET = "s3cr3t"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode()
        try:
            raw = json.dumps(json.loads(raw), sort_keys=True,
                             separators=(",", ":"))
        except Exception:
            pass
        ts = self.headers.get("X-Timestamp", "")
        nonce = self.headers.get("X-Nonce", "")
        got = self.headers.get("X-Signature", "")
        canonical = "POST\n/api/x\n\n{}\n{}\n{}".format(raw, ts, nonce)
        want = hmac.new(SECRET.encode(), canonical.encode(),
                        hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(got, want)
        body = b'{"ok":true}' if ok else b'{"error":"bad signature"}'
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def hmac_case():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    ident = {"signer": {
        "type": "hmac", "secret": SECRET,
        "string": "{method}\n{path}\n{query}\n{body}\n{timestamp}\n{nonce}",
        "header": "X-Signature",
        "timestamp_header": "X-Timestamp",
        "nonce_header": "X-Nonce",
    }}
    req = {"method": "POST", "url": base + "/api/x",
           "headers": {}, "json": {"b": 2}}
    signed = S.sign_request(ident, req)
    r = requests.post(signed["url"], json=signed["json"],
                      headers=signed["headers"], timeout=5)
    good = r.status_code == 200 and "X-Signature" in signed["headers"]
    tampered = requests.post(signed["url"], json={"b": 3},
                             headers=signed["headers"], timeout=5)
    bad = tampered.status_code == 401
    srv.shutdown()
    ok = good and bad and SECRET not in json.dumps(signed)
    print(f"[{'PASS' if ok else 'FAIL'}] hmac sign + tamper rejection")
    return ok


def eip712_case():
    try:
        from eth_account import Account
        from eth_account.messages import encode_typed_data
    except Exception:
        print("[SKIP] eip712 sign + recover: eth-account not installed")
        return True
    account = Account.create()
    identity = {"signer": {
        "type": "eip712",
        "private_key": account.key.hex(),
        "domain": {"name": "Test", "version": "1", "chainId": 1},
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
            ],
            "Agent": [
                {"name": "signer", "type": "address"},
                {"name": "nonce", "type": "uint256"},
                {"name": "value", "type": "uint256"},
            ],
        },
        "primary_type": "Agent",
        "message": {"signer": "{address}", "nonce": "{nonce}",
                    "value": "{body.value}"},
        "attach": {"body": {"signer": "{address}", "nonce": "{nonce}",
                            "value": "{body.value}",
                            "signature": "{signature}"}},
    }}
    req = {"method": "POST", "url": "https://api.test/v1/action",
           "headers": {}, "json": {"value": 7}}
    signed = S.sign_request(identity, req)
    body = signed["json"]
    full = {
        "types": identity["signer"]["types"],
        "primaryType": "Agent",
        "domain": identity["signer"]["domain"],
        "message": {"signer": body["signer"], "nonce": body["nonce"],
                    "value": body["value"]},
    }
    recovered = Account.recover_message(
        encode_typed_data(full_message=full), signature=body["signature"])
    ok = (recovered.lower() == account.address.lower()
          and signed["headers"].get("X-Signer-Address") == account.address
          and "private_key" not in json.dumps(signed)
          and str(account.key.hex()) not in json.dumps(signed))
    print(f"[{'PASS' if ok else 'FAIL'}] eip712 sign + recover")
    return ok


def main():
    results = [hmac_case(), eip712_case()]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
