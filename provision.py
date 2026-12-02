#!/usr/bin/env python3
"""provision.py - create test accounts and emit identities.json.

Supports API signup + email verification (HTTP inbox, Mailpit, IMAP) and
reuses auth_bootstrap.py for login. Browser signup is intentionally not
automated: CAPTCHA, phone and KYC flows must stay manual.

Config (provision.json):

{
  "confirm": true,
  "allow_account_creation": true,
  "base_url": "https://app.example",
  "inbox": {"type": "mailpit", "url": "http://127.0.0.1:8025"},
  "signup": {
    "path": "/api/register", "method": "POST",
    "json": {"email": "{email}", "password": "{password}"}
  },
  "verify": {
    "type": "code", "code_regex": "\\b\\d{6}\\b",
    "path": "/api/verify", "method": "POST",
    "json": {"email": "{email}", "code": "{code}"}
  },
  "login": {
    "method": "POST", "path": "/api/login",
    "json": {"email": "{email}", "password": "{password}"},
    "extract": {"token": "token", "header": "Authorization", "prefix": "Bearer "}
  },
  "accounts": [
    {"role": "owner", "email": "owner+{rand}@lab.test", "password": {"env": "OWNER_PASS"}},
    {"role": "tester", "email": "tester+{rand}@lab.test", "password": {"env": "TESTER_PASS"}}
  ]
}
"""
import argparse
import imaplib
import json
import os
import re
import secrets
import sys
import email
from email.header import decode_header
from urllib.parse import urljoin

import requests

import auth_bootstrap
import identity
import scope as scope_mod


def _render(value, variables):
    if isinstance(value, dict):
        return {k: _render(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, variables) for v in value]
    if isinstance(value, str):
        for k, v in variables.items():
            value = value.replace("{" + k + "}", str(v))
    return value


def _message_text(msg):
    body = msg.get("body") or msg.get("Body") or msg.get("Text") or msg.get("HTML") or ""
    if not body and msg.get("ID"):
        return None
    return str(body)


def _http_messages(cfg):
    url = cfg["url"]
    r = requests.get(url, timeout=15, verify=False)
    data = r.json()
    messages = data.get("messages") if isinstance(data, dict) else data
    return messages or []


def _mailpit_messages(cfg):
    base = cfg["url"].rstrip("/")
    r = requests.get(base + "/api/v1/messages?limit=50", timeout=15, verify=False)
    data = r.json()
    out = []
    for m in data.get("messages") or []:
        body = m.get("Snippet") or m.get("Text") or m.get("HTML") or ""
        if m.get("ID"):
            try:
                full = requests.get(base + f"/api/v1/message/{m['ID']}",
                                    timeout=15, verify=False).json()
                body = full.get("Text") or full.get("HTML") or body
            except Exception:  # noqa: BLE001
                pass
        out.append({"to": [t.get("Address", "") for t in m.get("To") or []],
                    "subject": m.get("Subject", ""), "body": body})
    return out


def _imap_messages(cfg):
    mail = imaplib.IMAP4_SSL(cfg["host"], int(cfg.get("port", 993)))
    password = identity.resolve(cfg.get("password", ""))
    mail.login(cfg["user"], password)
    mail.select(cfg.get("folder", "INBOX"))
    _, data = mail.search(None, "UNSEEN")
    out = []
    for num in (data[0].split() if data and data[0] else []):
        _, parts = mail.fetch(num, "(RFC822)")
        raw = parts[0][1]
        msg = email.message_from_bytes(raw)
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() in ("text/plain", "text/html"):
                    body += part.get_payload(decode=True).decode(errors="ignore")
        else:
            body = msg.get_payload(decode=True).decode(errors="ignore")
        to = msg.get("To", "")
        out.append({"to": [to], "subject": msg.get("Subject", ""), "body": body})
    mail.logout()
    return out


def messages(cfg):
    kind = (cfg.get("type") or "http").lower()
    if kind == "mailpit":
        return _mailpit_messages(cfg)
    if kind == "imap":
        return _imap_messages(cfg)
    return _http_messages(cfg)


def _find_message(inbox, address, timeout=30):
    import time
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for msg in messages(inbox):
            recipients = " ".join(msg.get("to") or [])
            if address.lower() in recipients.lower() or not recipients:
                return msg
        time.sleep(2)
    return None


def _verify(base, cfg, msg, address, session):
    body = _message_text(msg) or ""
    if cfg.get("type") == "link":
        m = re.search(cfg.get("link_regex") or r"https?://\S+", body)
        if not m:
            raise RuntimeError("verification link not found in email")
        link = m.group(0).rstrip(").,>")
        r = session.get(link, timeout=20, verify=False, allow_redirects=True)
        if r.status_code >= 400:
            raise RuntimeError(f"verification link failed: HTTP {r.status_code}")
        return
    m = re.search(cfg.get("code_regex") or r"\b\d{4,8}\b", body)
    if not m:
        raise RuntimeError("verification code not found in email")
    code = m.group(0)
    path = cfg.get("path")
    if not path:
        return
    url = urljoin(base, path)
    data = _render(cfg.get("json") or {"email": "{email}", "code": "{code}"},
                   {"email": address, "code": code})
    r = session.request(str(cfg.get("method") or "POST").upper(), url,
                        json=data, timeout=20, verify=False)
    if r.status_code >= 400:
        raise RuntimeError(f"verification failed: HTTP {r.status_code}")


def provision(cfg, scope_path):
    if cfg.get("confirm") is not True or cfg.get("allow_account_creation") is not True:
        raise RuntimeError("confirm and allow_account_creation must be true")
    sc = scope_mod.Scope.load(scope_path)
    base = cfg["base_url"]
    if not sc.permits_url(base):
        raise RuntimeError(f"base URL out of scope: {base}")
    rps = sc.max_rps or 5
    scope_mod.install_guard(sc, scope_mod.RateLimiter(rps))
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})

    out = {"identities": {}, "tokens": {}}
    password = cfg.get("password")
    for account in cfg.get("accounts") or []:
        role = account.get("role") or "owner"
        variables = {"rand": secrets.token_hex(3), "role": role,
                     "password": identity.resolve(account.get("password") or password or "")}
        address = _render(account.get("email") or f"{role}+{{rand}}@example.test", variables)
        variables["email"] = address
        signup = _render(cfg.get("signup") or {}, variables)
        path = signup.get("path") or "/register"
        url = urljoin(base, path)
        method = str(signup.get("method") or "POST").upper()
        kwargs = {"timeout": 20, "verify": False}
        if "json" in signup:
            kwargs["json"] = signup["json"]
        elif "data" in signup:
            kwargs["data"] = signup["data"]
        r = session.request(method, url, **kwargs)
        if r.status_code >= 400:
            raise RuntimeError(f"signup failed for {role}: HTTP {r.status_code}")

        msg = _find_message(cfg.get("inbox") or {"type": "http"}, address)
        if msg is None:
            raise RuntimeError(f"verification email not found for {address}")
        _verify(base, cfg.get("verify") or {}, msg, address, session)

        login = _render(cfg.get("login") or {}, variables)
        extract = cfg.get("extract") or login.get("extract") or {}
        headers, token = auth_bootstrap.build_identity(
            base, {"login": login, "extract": extract})
        out["identities"][role] = {"headers": headers}
        if token:
            out["tokens"][role] = token
    return out


def main():
    ap = argparse.ArgumentParser(description="Provision test accounts")
    ap.add_argument("-c", "--config", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--scope", required=True)
    args = ap.parse_args()
    cfg = json.load(open(args.config))
    try:
        out = provision(cfg, args.scope)
    except Exception as e:  # noqa: BLE001
        print(f"[FAIL] {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    with open(args.output, "w") as fh:
        json.dump(out, fh, indent=2)
    try:
        os.chmod(args.output, 0o600)
    except OSError:
        pass
    print(f"[ok] {len(out['identities'])} identities -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
