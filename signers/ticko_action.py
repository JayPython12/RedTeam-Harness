#!/usr/bin/env python3
"""ticko_action signer for signing.py.

Signer config example (inside an identity):

  "signer": {
    "type": "signers.ticko_action:sign",
    "private_key": {"env": "TICKO_B_PK"},
    "chain_id": 84257,
    "profile": "ticko",
    "action_tag": "CancelOrder",
    "action_fields": ["order_id"],
    "target_address": "0x..."
  }

The request body supplies the action fields. The signer reuses
agent_binding's Ticko action hash and typed-data implementation so the two
modules cannot drift.
"""
import json
import time

ZERO = "0x0000000000000000000000000000000000000000"


def _params(body, cfg):
    fields = cfg.get("action_fields")
    if fields:
        return {k: body[k] for k in fields if k in body}
    declared = cfg.get("action_params")
    if declared is not None:
        return dict(declared)
    return {}


def sign(cfg, ident, request):
    from modules import agent_binding as ab
    import identity

    cfg = identity.resolve(cfg)
    body = dict(request.get("json") or {})
    target = (cfg.get("target_address") or ident.get("target_address")
              or body.get("target_address"))
    action = {
        "action_tag": cfg.get("action_tag"),
        "action_params": _params(body, cfg),
        "target_address": target,
        "extra_body": body,
    }
    if action["action_tag"] is None:
        raise ValueError("ticko_action signer requires action_tag")

    ab_cfg = {"signer": dict(cfg)}
    signed = ab._sign_action(ab_cfg, action)
    request["json"] = signed
    return request
