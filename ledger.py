#!/usr/bin/env python3
"""ledger.py - identifiers the assessment created on the target.

Answers "what did we leave behind?" for cleanup and client hand-off. Modules
register objects they create (orders, uploads, accounts); the harness writes
JSON + CSV beside the report.

Never stores secrets: detail keys that look like credentials are dropped.
"""
import csv
import json
import os
import re
import threading
from datetime import datetime, timezone

_SECRET = re.compile(r"pass|pwd|secret|token|key|credential|cookie|session|auth|otp|signature",
                     re.I)
_LOCK = threading.RLock()
_ENTRIES = {}
_PATH = None


def _now():
    return datetime.now(timezone.utc).isoformat()


def _clean(details):
    if not isinstance(details, dict):
        return {}
    out = {}
    for key, value in list(details.items())[:20]:
        if not isinstance(key, str) or _SECRET.search(key):
            continue
        text = json.dumps(value, default=str) if isinstance(value, (dict, list)) \
            else "" if value is None else str(value)
        if text.strip():
            out[key.strip()[:80]] = text[:300]
    return out


def configure(path):
    """Set the JSON output path; call once per run."""
    global _PATH
    _PATH = path


def record(identifier, kind="object", source="created", module="", details=None):
    identifier = str(identifier or "").strip()
    if not identifier:
        return None
    with _LOCK:
        entry = _ENTRIES.get(identifier)
        if entry is None:
            entry = {
                "identifier": identifier,
                "kind": kind,
                "source": source,
                "module": module,
                "status": "active",
                "created_at": _now(),
                "details": _clean(details),
            }
            _ENTRIES[identifier] = entry
        else:
            if module and module not in (entry.get("module") or ""):
                entry["module"] = (entry.get("module") + "," + module).strip(",")
            entry.setdefault("details", {}).update(_clean(details))
        return entry


def mark_deleted(identifier):
    identifier = str(identifier or "").strip()
    with _LOCK:
        entry = _ENTRIES.get(identifier)
        if entry:
            entry["status"] = "deleted"
            entry["deleted_at"] = _now()
        return entry


def entries():
    with _LOCK:
        return [dict(e) for e in _ENTRIES.values()]


def summary():
    rows = entries()
    return {
        "total": len(rows),
        "active": sum(1 for e in rows if e.get("status") == "active"),
        "deleted": sum(1 for e in rows if e.get("status") == "deleted"),
    }


def save():
    if not _PATH:
        return None
    parent = os.path.dirname(_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = {"updated": _now(), "summary": summary(), "objects": entries()}
    with open(_PATH, "w") as fh:
        json.dump(payload, fh, indent=2)
    csv_path = os.path.join(parent or ".", "test_objects.csv")
    with open(csv_path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["identifier", "kind", "source", "module", "status",
                         "created_at", "deleted_at", "details"])
        for row in entries():
            writer.writerow([
                row.get("identifier", ""), row.get("kind", ""),
                row.get("source", ""), row.get("module", ""),
                row.get("status", ""), row.get("created_at", ""),
                row.get("deleted_at", ""),
                json.dumps(row.get("details") or {}, sort_keys=True),
            ])
    return _PATH


def render_report_section():
    rows = entries()
    lines = ["## Test Objects", "",
             "> Identifiers this assessment created on the target. Verify "
             "cleanup before closing the engagement.", ""]
    if not rows:
        lines += ["No test objects were recorded.", ""]
        return "\n".join(lines)
    lines += ["| Identifier | Kind | Module | Status |", "|---|---|---|---|"]
    for row in rows:
        lines.append(f"| `{row.get('identifier')}` | {row.get('kind')} | "
                     f"{row.get('module') or '-'} | {row.get('status')} |")
    counts = summary()
    lines += ["", f"**Cleanup:** {counts['deleted']} deleted, "
                  f"{counts['active']} active.", ""]
    return "\n".join(lines)


def reset():
    """Test helper."""
    global _PATH
    with _LOCK:
        _ENTRIES.clear()
        _PATH = None
