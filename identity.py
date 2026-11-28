#!/usr/bin/env python3
"""identity.py - one identity contract for all authenticated modules.

An identity may carry:
  headers      {"Authorization": "Bearer ..."}
  cookies      {"session": "..."} or "a=1; b=2"
  path_vars    {"key": "..."}        substituted into {key} in the path
  query        {"tenant": "..."}     merged into query params
  body_vars    {"project": "..."}    exact "{project}" values in a JSON body

Values may be {"env": "NAME"} anywhere; they are resolved at load time.
Secrets never need to live in the file.
"""
import json
import os


def resolve(value):
    if isinstance(value, dict):
        if set(value.keys()) == {"env"}:
            return os.environ.get(value["env"], "")
        return {k: resolve(v) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v) for v in value]
    return value


def load(path):
    with open(path) as fh:
        return resolve(json.load(fh))


def identities(path):
    data = load(path)
    return data.get("identities", data) if isinstance(data, dict) else {}


def headers(ident):
    if not ident:
        return {}
    out = dict(ident.get("headers") or {})
    cookies = ident.get("cookies")
    if isinstance(cookies, dict):
        joined = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if joined:
            out.setdefault("Cookie", joined)
    elif isinstance(cookies, str) and cookies:
        out.setdefault("Cookie", cookies)
    return out


def path(value, ident):
    if not ident:
        return value
    for key, val in (ident.get("path_vars") or {}).items():
        value = value.replace("{" + key + "}", str(val))
    return value


def query(params, ident):
    out = dict(params or {})
    if ident:
        out.update(ident.get("query") or {})
    return out


def body(value, ident):
    if not ident:
        return value
    variables = {**(ident.get("path_vars") or {}), **(ident.get("body_vars") or {})}

    def sub(v):
        if isinstance(v, dict):
            return {k: sub(x) for k, x in v.items()}
        if isinstance(v, list):
            return [sub(x) for x in v]
        if isinstance(v, str):
            for k, val in variables.items():
                if v == "{" + k + "}":
                    return val
        return v

    return sub(value)


def unresolved(value):
    """True if a path/body still contains a {placeholder}."""
    if isinstance(value, str):
        return bool(__import__("re").search(r"\{[A-Za-z_][A-Za-z0-9_]*\}", value))
    return False
