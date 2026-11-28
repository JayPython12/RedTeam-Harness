#!/usr/bin/env python3
"""auth_bootstrap.py - log in as one or more identities and emit identities.json.

Config (auth.json):

{
  "base_url": "https://api.example",
  "identities": {
    "owner": {
      "login": {
        "method": "POST", "path": "/api/login",
        "json": {"email": "owner@example.test",
                 "password": {"env": "OWNER_PASS"}}
      },
      "extract": {"token": "access_token", "header": "Authorization",
                  "prefix": "Bearer ", "cookies": false}
    },
    "tester": { "...": "..." }
  }
}

Passwords come from env vars via {"env": "NAME"} and are never written to the
output. The output is compatible with --identities and is chmod 0600.
"""
import argparse
import json
import os
import sys
from urllib.parse import urljoin

import requests


def _resolve(value):
    if isinstance(value, dict):
        if set(value.keys()) == {"env"}:
            return os.environ.get(value["env"], "")
        return {k: _resolve(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(v) for v in value]
    return value


def _extract(payload, dotted, default=None):
    cur = payload
    for part in str(dotted).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def build_identity(base, cfg):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    login = cfg.get("login") or {}
    method = login.get("method", "POST").upper()
    url = (login["path"] if str(login.get("path", "")).startswith(("http://", "https://"))
           else urljoin(base, login.get("path", "/login")))
    kwargs = {"timeout": 20, "verify": False, "allow_redirects": False,
              "headers": _resolve(login.get("headers") or {})}
    if "json" in login:
        kwargs["json"] = _resolve(login["json"])
    elif "data" in login:
        kwargs["data"] = _resolve(login["data"])

    r = session.request(method, url, **kwargs)
    if not (200 <= r.status_code < 300):
        raise RuntimeError(f"login failed: HTTP {r.status_code}")

    try:
        payload = r.json()
    except Exception:  # noqa: BLE001
        payload = {}

    ext = cfg.get("extract") or {}
    token = _extract(payload, ext.get("token", "access_token"))
    headers = {}
    if token:
        headers[ext.get("header", "Authorization")] = \
            f"{ext.get('prefix', 'Bearer ')}{token}"
    if ext.get("cookies"):
        cookie = "; ".join(f"{c.name}={c.value}" for c in session.cookies)
        if cookie:
            headers["Cookie"] = cookie
    headers.update(ext.get("extra_headers") or {})
    return headers, token


def main():
    ap = argparse.ArgumentParser(description="Log in and emit identities.json")
    ap.add_argument("-c", "--config", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("-t", "--target", help="override base_url")
    args = ap.parse_args()

    with open(args.config) as fh:
        cfg = json.load(fh)
    base = args.target or cfg.get("base_url")
    if not base:
        print("[!] base_url missing (use -t)", file=sys.stderr)
        return 2

    out = {"identities": {}, "tokens": {}}
    failed = False
    for name, icfg in (cfg.get("identities") or {}).items():
        try:
            headers, token = build_identity(base, icfg)
        except Exception as e:  # noqa: BLE001
            print(f"[FAIL] {name}: {e}", file=sys.stderr)
            failed = True
            continue
        out["identities"][name] = {"headers": headers}
        if token:
            out["tokens"][name] = token
        print(f"[ok] {name}: {', '.join(headers) or '(no headers)'}")

    if failed:
        return 2

    with open(args.output, "w") as fh:
        json.dump(out, fh, indent=2)
    try:
        os.chmod(args.output, 0o600)
    except OSError:
        pass
    print(f"[ok] wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
