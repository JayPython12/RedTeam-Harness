"""Generic EIP-712 typed-data signer."""
import secrets
import time

import signing


def sign(cfg, ident, request):
    try:
        from eth_account import Account
        from eth_account.messages import encode_typed_data
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(
            "eip712 signer requires the optional 'eth-account' package") from e
    private_key = str(cfg.get("private_key") or "")
    if not private_key:
        raise ValueError("eip712 signer requires private_key")
    account = Account.from_key(private_key)
    domain = cfg.get("domain") or {}
    types = cfg.get("types") or {}
    primary = cfg.get("primary_type") or cfg.get("primaryType")
    if not primary:
        raise ValueError("eip712 signer requires primary_type")

    now = int(time.time())
    body = request.get("json") or {}
    variables = signing.base_variables(request)
    variables.update({
        "address": account.address,
        "signer_address": account.address,
        "nonce": body.get("nonce") or cfg.get("nonce") or secrets.randbits(63),
        "expires_after": body.get("expires_after")
        or now + int(cfg.get("ttl_seconds", 600)),
        "timestamp": now,
    })

    message = signing.render(cfg.get("message") or {}, variables)
    full = {"types": types, "primaryType": primary,
            "domain": domain, "message": message}
    signed = Account.sign_message(encode_typed_data(full_message=full),
                                  private_key=private_key)
    signature = signed.signature.hex()
    if not signature.startswith("0x"):
        signature = "0x" + signature
    variables.update({
        "signature": signature,
        "signature_r": hex(signed.r),
        "signature_s": hex(signed.s),
        "signature_v": signed.v,
    })
    request["headers"]["X-Signer-Address"] = account.address
    return signing.apply_attach(request, cfg.get("attach"), variables)
