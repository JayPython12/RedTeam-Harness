#!/usr/bin/env python3
"""signing.py - protocol-agnostic request signing.

An identity may carry a ``signer`` block. Modules call ``sign_request`` just
before sending, and the signer attaches headers/body fields. Built-ins:

  hmac     canonical string + shared secret
  eip712   EIP-712 typed data + secp256k1 key

Custom signers use ``"type": "module:function"`` where the function has the
signature ``fn(config, identity, request) -> request``.

Request shape:
  {"method": "POST", "url": "...", "headers": {...},
   "json": {...} | "data": "...", "params": {...}}

Secrets use {"env": "NAME"} and are resolved here, never written to output.
"""
import importlib
import json
import re
import secrets
import time
from urllib.parse import parse_qsl, urlencode, urlparse

import identity as identity_mod

REGISTRY = {}
_PLACEHOLDER = re.compile(r"\{([a-zA-Z0-9_.]+)\}")


def register(name, fn):
    REGISTRY[name] = fn


def _load(path):
    if ":" not in path:
        raise ValueError(f"unknown signer type: {path}")
    module_name, func_name = path.split(":", 1)
    module = importlib.import_module(module_name)
    return getattr(module, func_name)


def _body_text(request):
    if "json" in request and request["json"] is not None:
        return json.dumps(request["json"], sort_keys=True, separators=(",", ":"))
    if request.get("data") is not None:
        data = request["data"]
        return data.decode() if isinstance(data, bytes) else str(data)
    return ""


def _lookup(variables, dotted):
    parts = dotted.split(".")
    current = variables
    if len(parts) > 1 and parts[0] == "body" and isinstance(variables.get("body"), str):
        current = variables.get("json") or {}
        parts = parts[1:]
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return ""
    return current


def render(value, variables):
    """Render strings like '{signature}' / '{body.id}'."""
    if isinstance(value, dict):
        return {k: render(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, variables) for v in value]
    if not isinstance(value, str):
        return value
    whole = _PLACEHOLDER.fullmatch(value)
    if whole:
        return _lookup(variables, whole.group(1))

    def sub(match):
        return str(_lookup(variables, match.group(1)))
    return _PLACEHOLDER.sub(sub, value)


def apply_attach(request, attach, variables):
    if not attach:
        return request
    headers = dict(request.get("headers") or {})
    for key, value in (attach.get("headers") or {}).items():
        headers[key] = str(render(value, variables))
    if headers:
        request["headers"] = headers
    if attach.get("body"):
        body = dict(request.get("json") or {})
        body.update(render(attach["body"], variables))
        request["json"] = body
    if attach.get("query"):
        params = dict(request.get("params") or {})
        params.update(render(attach["query"], variables))
        request["params"] = params
    return request


def base_variables(request):
    url = request.get("url", "")
    parsed = urlparse(url)
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    return {
        "method": request.get("method", "GET").upper(),
        "url": url,
        "path": parsed.path or "/",
        "query": query,
        "body": _body_text(request),
        "json": request.get("json") or {},
        "timestamp": int(time.time()),
        "nonce": secrets.randbits(63),
    }


def sign_request(identity, request):
    """Apply the identity's signer to a request dict; returns a new dict."""
    ident = identity or {}
    cfg = ident.get("signer")
    if not cfg:
        return request
    cfg = identity_mod.resolve(cfg)
    stype = str(cfg.get("type") or "").strip()
    if not stype or stype == "none":
        return request
    fn = REGISTRY.get(stype) or _load(stype)
    signed = dict(request)
    signed["headers"] = dict(request.get("headers") or {})
    return fn(cfg, ident, signed)


# Built-ins are imported last to avoid a cycle at module import time.
import signers.hmac as _hmac_signer      # noqa: E402

register("hmac", _hmac_signer.sign)
try:
    import signers.eip712 as _eip712_signer  # noqa: E402
    register("eip712", _eip712_signer.sign)
except Exception:  # optional dependency absent
    def _eip712_missing(cfg, ident, request):
        raise RuntimeError("eip712 signer requires the optional "
                           "'eth-account' package")
    register("eip712", _eip712_missing)
