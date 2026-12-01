"""Generic HMAC request signer."""
import base64
import hashlib
import hmac as _hmac
import secrets
import time

import signing


def sign(cfg, ident, request):
    secret = str(cfg.get("secret") or "")
    if not secret:
        raise ValueError("hmac signer requires secret")
    algorithm = str(cfg.get("algorithm") or "sha256").lower()
    digest = getattr(hashlib, algorithm, None)
    if digest is None:
        raise ValueError(f"unsupported hmac algorithm: {algorithm}")

    variables = signing.base_variables(request)
    variables["nonce"] = cfg.get("nonce") or secrets.token_hex(8)
    variables["timestamp"] = int(time.time())

    template = cfg.get(
        "string",
        "{method}\n{path}\n{query}\n{body}\n{timestamp}\n{nonce}")
    canonical = str(signing.render(template, variables))
    mac = _hmac.new(secret.encode(), canonical.encode(), digest).digest()
    encoding = str(cfg.get("encoding") or "hex").lower()
    signature = base64.b64encode(mac).decode() if encoding == "base64" else mac.hex()

    header = cfg.get("header", "X-Signature")
    request["headers"][header] = f"{cfg.get('prefix', '')}{signature}"
    if cfg.get("timestamp_header"):
        request["headers"][cfg["timestamp_header"]] = str(variables["timestamp"])
    if cfg.get("nonce_header"):
        request["headers"][cfg["nonce_header"]] = str(variables["nonce"])
    if cfg.get("authorization"):
        request["headers"]["Authorization"] = str(
            signing.render(cfg["authorization"], {
                **variables,
                "signature": signature,
                "api_key": cfg.get("api_key", ""),
            }))
    return request
