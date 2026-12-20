#!/usr/bin/env python3
"""auth_browser.py - drive a real browser login and emit identities.json.

Some targets cannot be authenticated with a single API call (SPA login, CSRF
tokens, redirects, OTP). This tool fills the login form in headless Chrome,
waits for the post-login page, then captures cookies, localStorage tokens and
an optional Playwright storage_state.

Config (auth-browser.json):

{
  "base_url": "https://app.example",
  "identities": {
    "owner": {
      "login_url": "https://app.example/login",
      "username_selector": "input[name=email]",
      "password_selector": "input[name=password]",
      "submit_selector": "button[type=submit]",
      "username": "owner@example.test",
      "password": {"env": "OWNER_PASS"},
      "totp": {"env": "OWNER_TOTP_SECRET"},
      "totp_selector": "input[name=otp]",
      "wait_for": "/dashboard",
      "storage_state": "state/owner.json",
      "extract": {
        "cookies": true,
        "local_storage": [
          {"key": "access_token", "header": "Authorization", "prefix": "Bearer "}
        ]
      }
    }
  }
}

Secrets come from env via {"env": "NAME"} and are never written to output.
Output is identities.json (mode 0600) compatible with --identities.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from urllib.parse import urljoin, urlparse

import scope as scope_mod

DEFAULT_CHROME = "/usr/bin/google-chrome"


def _resolve(value):
    if isinstance(value, dict):
        if set(value.keys()) == {"env"}:
            return os.environ.get(value["env"], "")
        return {k: _resolve(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(v) for v in value]
    return value


def _totp(secret):
    """RFC 6238 TOTP (6 digits, 30s) without external dependencies."""
    key = base64.b32decode(secret.strip().replace(" ", "").upper())
    counter = struct.pack(">Q", int(time.time()) // 30)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{code % 1000000:06d}"


def _allowed(url, base_host, sc):
    if url.startswith(("data:", "blob:", "about:")):
        return True
    if sc is not None:
        return sc.permits_url(url)
    return (urlparse(url).hostname or "") == base_host


def login_identity(base, cfg, sc, chrome):
    from playwright.sync_api import sync_playwright

    login_url = cfg.get("login_url") or urljoin(base, "/login")
    base_host = urlparse(base).hostname or ""
    username = _resolve(cfg.get("username", ""))
    password = _resolve(cfg.get("password", ""))
    totp_secret = _resolve(cfg.get("totp", ""))
    result = {"headers": {}, "cookies": {}, "storage_state": None}

    with sync_playwright() as p:
        launch = {"headless": True, "args": ["--no-sandbox"]}
        if os.path.exists(chrome):
            launch["executable_path"] = chrome
        browser = p.chromium.launch(**launch)
        context = browser.new_context()
        page = context.new_page()

        def guard(route):
            url = route.request.url
            if url.startswith(("data:", "blob:", "about:")):
                allowed = True
            elif scope_mod.current_scope() is not None:
                allowed = scope_mod.check_url(url)
            else:
                allowed = _allowed(url, base_host, sc)
            if allowed:
                route.continue_()
            else:
                route.abort()

        page.route("**/*", guard)
        page.goto(login_url, wait_until="domcontentloaded", timeout=30000)

        if cfg.get("username_selector"):
            page.fill(cfg["username_selector"], username)
        if cfg.get("password_selector"):
            page.fill(cfg["password_selector"], password)
        if totp_secret and cfg.get("totp_selector"):
            page.fill(cfg["totp_selector"], _totp(totp_secret))

        if cfg.get("submit_selector"):
            page.click(cfg["submit_selector"])
        else:
            page.keyboard.press("Enter")

        wait_for = cfg.get("wait_for")
        try:
            if wait_for:
                if str(wait_for).startswith(("http://", "https://", "/")):
                    page.wait_for_url(f"**{wait_for}**", timeout=30000)
                else:
                    page.wait_for_selector(wait_for, timeout=30000)
            else:
                page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:  # noqa: BLE001
            page.wait_for_timeout(2000)

        cookies = context.cookies()
        cookie_map = {c["name"]: c["value"] for c in cookies
                      if (c.get("domain") or "").lstrip(".")
                      .endswith(base_host)}
        result["cookies"] = cookie_map
        if cookie_map:
            result["headers"]["Cookie"] = "; ".join(
                f"{k}={v}" for k, v in cookie_map.items())

        extract = cfg.get("extract") or {}
        for item in extract.get("local_storage") or []:
            key = item.get("key")
            if not key:
                continue
            try:
                value = page.evaluate("k => localStorage.getItem(k)", key)
            except Exception:  # noqa: BLE001
                value = None
            if value:
                header = item.get("header", "Authorization")
                result["headers"][header] = f"{item.get('prefix', '')}{value}"

        result["headers"].update(_resolve(cfg.get("extra_headers") or {}))
        if not result["headers"]:
            raise RuntimeError("login completed but no cookie or token was captured")

        state_path = cfg.get("storage_state")
        if state_path:
            os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
            context.storage_state(path=state_path)
            result["storage_state"] = state_path

        browser.close()
    return result


def main():
    ap = argparse.ArgumentParser(description="Browser login -> identities.json")
    ap.add_argument("-c", "--config", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--scope", help="engagement scope file")
    ap.add_argument("--unscoped", "--no-scope", dest="unscoped",
                    action="store_true",
                    help="explicit open assessment (no in_scope host allowlist)")
    ap.add_argument("-t", "--target", help="override base_url")
    args = ap.parse_args()

    with open(args.config) as fh:
        cfg = json.load(fh)
    base = args.target or cfg.get("base_url")
    if not base:
        print("[!] base_url missing (use -t)", file=sys.stderr)
        return 2

    try:
        sc = scope_mod.resolve_scope(args.scope, args.unscoped,
                                     engagement="auth-browser")
    except Exception as e:  # noqa: BLE001
        print(f"[SCOPE] {e}", file=sys.stderr)
        return 2
    if not sc.permits_url(base):
        print(f"[SCOPE] refusing out-of-scope target: {base}", file=sys.stderr)
        return 2
    print(f"[SCOPE] {sc.summary()}", file=sys.stderr)
    if sc.unscoped:
        print("[SCOPE] open mode: no in_scope host allowlist; rate limit and "
              "stop controls still apply", file=sys.stderr)
    scope_mod.install_guard(sc, scope_mod.RateLimiter(sc.max_rps or 5))

    out = {"identities": {}, "tokens": {}}
    failed = False
    chrome = os.environ.get("CHROME_PATH", DEFAULT_CHROME)
    for name, icfg in (cfg.get("identities") or {}).items():
        try:
            ident = login_identity(base, icfg, sc, chrome)
        except Exception as e:  # noqa: BLE001
            print(f"[FAIL] {name}: {type(e).__name__}: {e}", file=sys.stderr)
            failed = True
            continue
        out["identities"][name] = {
            "headers": ident["headers"],
            "cookies": ident["cookies"],
        }
        if ident["storage_state"]:
            out["identities"][name]["storage_state"] = ident["storage_state"]
        print(f"[ok] {name}: " + (", ".join(ident["headers"]) or "(no headers)"))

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
