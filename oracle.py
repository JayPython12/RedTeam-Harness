#!/usr/bin/env python3
"""oracle.py - semantic response comparison for access-control findings.

Byte equality is too strict (timestamps, nonces, UUIDs) and too loose (SPA
shells return the same HTML everywhere). This module normalises volatile
fields, classifies sensitive keys, and returns an explicit verdict that
requires an anonymous/wrong-role control before calling a finding.
"""
from __future__ import annotations

import re
from typing import Optional

VOLATILE_KEYS = {
    "timestamp", "createdat", "updatedat", "date", "time", "nonce",
    "requestid", "traceid", "csrf", "csrftoken", "expires", "expiresat",
    "issuedat", "iat", "exp", "jti", "sessionid", "etag", "lastmodified",
}
SENSITIVE_KEYS = {
    "email", "phone", "address", "fullname", "firstname", "lastname",
    "ssn", "dob", "birthdate", "balance", "iban", "card", "cardnumber",
    "token", "secret", "apikey", "password", "hash", "wallet", "privatekey",
    "seed", "kyc", "passport", "nationalid", "accountnumber", "salary",
}


def normalize(value):
    """Drop volatile fields and normalise UUID/timestamp strings."""
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in value.items()
                if str(k).lower() not in VOLATILE_KEYS}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    if isinstance(value, str):
        value = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\b", "<uuid>", value)
        return re.sub(r"\b\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?\b", "<ts>", value)
    return value


def json_body(resp):
    if resp is None:
        return None
    try:
        return resp.json()
    except Exception:  # noqa: BLE001
        return None


def _is_json(resp):
    if resp is None:
        return False
    ctype = (getattr(resp, "headers", {}) or {}).get("Content-Type", "")
    if "json" in str(ctype).lower():
        return True
    return json_body(resp) is not None


def _ok(resp):
    return resp is not None and 200 <= int(getattr(resp, "status_code", 0) or 0) < 300


def equivalent(a, b) -> bool:
    ja, jb = json_body(a), json_body(b)
    if ja is None or jb is None:
        return False
    return normalize(ja) == normalize(jb)


def sensitive_fields(obj) -> set:
    found = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS and v not in (None, "", [], {}):
                found.add(str(k).lower())
            found |= sensitive_fields(v)
    elif isinstance(obj, list):
        for v in obj[:20]:
            found |= sensitive_fields(v)
    return found


def compare(owner, tester, anon) -> dict:
    """Return an explicit access-control verdict.

    kinds:
      bola       tester got owner-equivalent JSON; anonymous denied
      candidate  tester got a 2xx JSON with sensitive fields; anonymous denied
      unauth     anonymous got owner-equivalent JSON with sensitive fields
      public     anonymous got owner-equivalent JSON without sensitive fields
      none       no differential worth reporting
    """
    result = {"kind": "none", "sensitive": [], "detail": ""}
    if not _ok(owner) or not _is_json(owner):
        return result

    if _ok(tester) and _is_json(tester):
        if equivalent(owner, tester):
            if not _ok(anon):
                result.update(kind="bola",
                              detail="tester received owner-equivalent JSON; "
                                     "anonymous denied")
                return result
        elif not _ok(anon):
            fields = sorted(sensitive_fields(json_body(tester)))
            if fields:
                result.update(kind="candidate", sensitive=fields,
                              detail=f"tester 2xx; fields={fields[:8]}; "
                                     f"anonymous denied")
                return result

    if _ok(anon) and _is_json(anon) and equivalent(owner, anon):
        fields = sorted(sensitive_fields(json_body(owner)))
        if fields:
            result.update(kind="unauth", sensitive=fields,
                          detail="anonymous received owner-equivalent JSON "
                                 "with sensitive fields")
        else:
            result.update(kind="public",
                          detail="anonymous received owner-equivalent JSON "
                                 "without sensitive fields")
    return result


def severity(kind: str) -> Optional[str]:
    return {"bola": "CRITICAL", "unauth": "CRITICAL",
            "candidate": "HIGH"}.get(kind)
