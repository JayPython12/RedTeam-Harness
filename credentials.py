#!/usr/bin/env python3
"""Credential/token lifecycle ledger.

Tracks identifiers, platforms, permissions, expiry, and revocation status. It
never stores secret values: secret-looking fields are dropped, notes are
redacted, and only non-secret metadata is persisted.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

_SECRET = re.compile(
    r"(?i)(pass|pwd|secret|token|key|credential|cookie|session|auth|otp|"
    r"signature|bearer|private)")
_SECRET_TEXT = re.compile(
    r"(?i)((?:^|[\s?&])(?:token|secret|password|passwd|api[_-]?key|key|code|otp)=)[^\s&#]+")
_LOCK = threading.RLock()
_STATE = {"path": None, "entries": {}}


class CredentialError(Exception):
    """Raised for malformed credential ledgers."""


def _now():
    return datetime.now(timezone.utc).isoformat()


def _parse_ts(value):
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        ts = datetime.fromisoformat(text)
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


def _expired(entry, now=None):
    ts = _parse_ts(entry.get("expires_at"))
    if ts is None:
        return False
    return ts < (now or datetime.now(timezone.utc))


def _effective_status(entry):
    if entry.get("status") == "revoked":
        return "revoked"
    if _expired(entry):
        return "expired"
    return entry.get("status") or "active"


def _redact(text):
    text = _SECRET_TEXT.sub(r"\1[redacted]", str(text or ""))
    text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[redacted]", text)
    return text[:500]


def _clean_details(details):
    if not isinstance(details, dict):
        return {}
    out = {}
    for key, value in list(details.items())[:20]:
        if not isinstance(key, str) or _SECRET.search(key):
            continue
        text = json.dumps(value, default=str) if isinstance(value, (dict, list)) \
            else "" if value is None else str(value)
        if text.strip():
            out[key.strip()[:80]] = _redact(text)[:300]
    return out


def configure(path):
    """Set the credential ledger path and load it if present."""
    path = Path(path)
    with _LOCK:
        _STATE["path"] = str(path)
        _STATE["entries"] = {}
        if path.exists() and path.stat().st_size:
            try:
                data = json.loads(path.read_text())
            except json.JSONDecodeError as exc:
                raise CredentialError(f"credential ledger is invalid: {exc}") from exc
            rows = data.get("credentials", data) if isinstance(data, dict) else data
            if not isinstance(rows, list):
                raise CredentialError("credential ledger must contain a list")
            for row in rows:
                if isinstance(row, dict) and row.get("id"):
                    _STATE["entries"][str(row["id"])] = dict(row)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.chmod(0o600)
    except OSError:
        pass
    return path


def load(path):
    """Return credential entries from a ledger without changing global state."""
    path = Path(path)
    if not path.is_file():
        return []
    data = json.loads(path.read_text())
    rows = data.get("credentials", data) if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise CredentialError("credential ledger must contain a list")
    return [dict(row) for row in rows if isinstance(row, dict) and row.get("id")]


def record(identifier, platform="", kind="api_token", label="", permissions=None,
           created_at=None, expires_at=None, status="active", notes="",
           details=None):
    """Add or update a non-secret credential record."""
    identifier = str(identifier or "").strip()
    if not identifier:
        return None
    with _LOCK:
        entry = _STATE["entries"].get(identifier)
        if entry is None:
            entry = {
                "id": identifier,
                "platform": str(platform or "")[:120],
                "kind": str(kind or "api_token")[:60],
                "label": _redact(label)[:160],
                "permissions": [],
                "created_at": created_at or _now(),
                "expires_at": expires_at or None,
                "status": status or "active",
                "notes": _redact(notes),
                "details": _clean_details(details),
            }
            _STATE["entries"][identifier] = entry
        else:
            if platform:
                entry["platform"] = str(platform)[:120]
            if kind:
                entry["kind"] = str(kind)[:60]
            if label:
                entry["label"] = _redact(label)[:160]
            if expires_at is not None:
                entry["expires_at"] = expires_at or None
            if status and status != "active":
                entry["status"] = status
            elif not entry.get("status"):
                entry["status"] = "active"
            if notes:
                entry["notes"] = _redact(notes)
            entry.setdefault("details", {}).update(_clean_details(details))
        if permissions is not None:
            if isinstance(permissions, str):
                permissions = [part.strip() for part in permissions.split(",") if part.strip()]
            entry["permissions"] = [str(p)[:80] for p in (permissions or []) if not _SECRET.search(str(p))]
        save()
        return dict(entry)


def revoke(identifier, note=""):
    identifier = str(identifier or "").strip()
    with _LOCK:
        entry = _STATE["entries"].get(identifier)
        if entry is None:
            return None
        entry["status"] = "revoked"
        entry["revoked_at"] = _now()
        if note:
            entry["notes"] = _redact(
                (entry.get("notes", "") + " | " if entry.get("notes") else "") + note)
        save()
        return dict(entry)


def entries():
    with _LOCK:
        return [dict(row) for row in _STATE["entries"].values()]


def summary(rows=None):
    rows = entries() if rows is None else list(rows)
    statuses = [_effective_status(row) for row in rows]
    return {
        "total": len(rows),
        "active": statuses.count("active"),
        "revoked": statuses.count("revoked"),
        "expired": statuses.count("expired"),
    }


def live():
    return [row for row in entries() if _effective_status(row) == "active"]


def save():
    path = _STATE["path"]
    if not path:
        return None
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = sorted(entries(), key=lambda row: row.get("id", ""))
    payload = {"updated": _now(), "summary": summary(rows), "credentials": rows}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True))
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return str(path)


def summary_file(path):
    return summary(load(path))


def render_report_section():
    rows = entries()
    lines = ["## Credentials", "",
             "> Non-secret credential metadata. Revoke every live credential "
             "before closing the engagement.", ""]
    if not rows:
        lines += ["No credentials recorded.", ""]
        return "\n".join(lines)
    lines += ["| ID | Platform | Kind | Permissions | Expires | Status |",
              "|---|---|---|---|---|---|"]
    for row in rows:
        lines.append(
            f"| `{row.get('id')}` | {row.get('platform') or '-'} | "
            f"{row.get('kind') or '-'} | "
            f"{', '.join(row.get('permissions') or []) or '-'} | "
            f"{row.get('expires_at') or '-'} | {_effective_status(row)} |")
    s = summary(rows)
    lines += ["", f"**Credentials:** {s['active']} active, {s['revoked']} revoked, "
                  f"{s['expired']} expired.", ""]
    return "\n".join(lines)


def reset():
    """Test helper."""
    with _LOCK:
        _STATE["path"] = None
        _STATE["entries"] = {}


def _main(argv=None):
    parser = argparse.ArgumentParser(
        description="Track non-secret credential metadata and revocation.")
    parser.add_argument("--path", default="output/credentials.json")
    parser.add_argument("--add", action="store_true", help="add/update a credential")
    parser.add_argument("--id", help="credential identifier (client ID/token ID)")
    parser.add_argument("--platform", default="")
    parser.add_argument("--kind", default="api_token")
    parser.add_argument("--label", default="")
    parser.add_argument("--permissions", default="",
                        help="comma-separated permission names")
    parser.add_argument("--expires", default=None, help="ISO-8601 expiry")
    parser.add_argument("--notes", default="")
    parser.add_argument("--revoke", metavar="ID", help="mark a credential revoked")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--require-revoked", action="store_true",
                        help="exit non-zero if any credential is still live")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        configure(args.path)
        if args.add:
            if not args.id:
                parser.error("--add requires --id")
            record(args.id, platform=args.platform, kind=args.kind,
                   label=args.label, permissions=args.permissions,
                   expires_at=args.expires, notes=args.notes)
        if args.revoke:
            if revoke(args.revoke) is None:
                print(f"[!] unknown credential: {args.revoke}", file=sys.stderr)
                return 2
        if args.list and not args.json:
            for row in entries():
                print(f"{row.get('id')}  {row.get('platform')}  "
                      f"{row.get('kind')}  {_effective_status(row)}")
        s = summary()
        if args.require_revoked and s["active"]:
            if not args.json:
                print(f"[FAIL] {s['active']} live credential(s) remain")
            return 1
        if args.json:
            print(json.dumps({"summary": s, "credentials": entries()},
                             indent=2, sort_keys=True))
        elif args.status or not args.add and not args.revoke and not args.list:
            print(f"credentials: {s['active']} active, {s['revoked']} revoked, "
                  f"{s['expired']} expired")
        return 0
    except CredentialError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(_main())
