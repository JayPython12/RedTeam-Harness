#!/usr/bin/env python3
"""payload_lib.py - load and filter the YAML payload catalog.

Data lives in ``payloads/<surface>.yaml``. This module does not send traffic;
it gives modules and operators a single, validated, profile-aware catalog.

Profiles:
  safe       risk=read, no ``aggressive`` tag
  standard   excludes ``aggressive``, ``destructive``, and ``financial``
  aggressive everything

Usage:
  python3 payload_lib.py --list-surfaces
  python3 payload_lib.py --surface xss --profile safe --tags modern --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    import yaml
except Exception as exc:  # pragma: no cover
    print(f"payload_lib: PyYAML is required: {exc}", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parent / "payloads"
RISKS = {"read", "oob", "credential", "state_change", "financial",
         "destructive", "exfil"}
PROFILES = ("safe", "standard", "aggressive")


class PayloadError(ValueError):
    pass


def _tags(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip().lower() for part in value.split(",") if part.strip()]
    return [str(part).strip().lower() for part in value if str(part).strip()]


def validate_file(path):
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text())
    except Exception as exc:  # noqa: BLE001
        raise PayloadError(f"{path}: cannot parse YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise PayloadError(f"{path}: top level must be a mapping")
    surface = str(data.get("surface") or "").strip().lower()
    if not surface:
        raise PayloadError(f"{path}: surface is required")
    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        raise PayloadError(f"{path}: entries must be a non-empty list")

    seen_ids = set()
    seen_payloads = set()
    out = []
    for index, entry in enumerate(entries):
        where = f"{path}: entry {index}"
        if not isinstance(entry, dict):
            raise PayloadError(f"{where}: must be a mapping")
        entry_id = str(entry.get("id") or "").strip()
        payload = entry.get("payload")
        if not entry_id:
            raise PayloadError(f"{where}: id is required")
        if entry_id in seen_ids:
            raise PayloadError(f"{where}: duplicate id {entry_id!r}")
        if not isinstance(payload, str) or not payload:
            raise PayloadError(f"{where}: payload must be a non-empty string")
        if payload in seen_payloads:
            raise PayloadError(f"{where}: duplicate payload")
        risk = str(entry.get("risk") or "read").strip().lower()
        if risk not in RISKS:
            raise PayloadError(f"{where}: invalid risk {risk!r}")
        tags = _tags(entry.get("tags"))
        clean = dict(entry)
        clean.update({"id": entry_id, "payload": payload, "risk": risk,
                      "tags": tags, "surface": surface})
        out.append(clean)
        seen_ids.add(entry_id)
        seen_payloads.add(payload)
    return surface, out


def _paths(surface=None, root=None):
    base = Path(root or ROOT)
    if surface:
        return [base / f"{surface}.yaml"]
    return sorted(path for path in base.glob("*.yaml"))


def load(surface=None, tags=None, profile="standard", max_payloads=None,
         root=None):
    """Return validated entries, filtered by surface/tags/profile."""
    profile = str(profile or "standard").lower()
    if profile not in PROFILES:
        raise PayloadError(f"profile must be one of {PROFILES}")
    wanted = set(_tags(tags))
    entries = []
    for path in _paths(surface, root):
        if not path.is_file():
            raise PayloadError(f"payload file not found: {path}")
        file_surface, rows = validate_file(path)
        if surface and file_surface != str(surface).lower():
            raise PayloadError(f"{path}: surface {file_surface!r} != {surface!r}")
        for row in rows:
            risk = row["risk"]
            row_tags = set(row["tags"])
            if profile == "safe" and risk != "read":
                continue
            if profile == "safe" and "aggressive" in row_tags:
                continue
            if profile == "standard" and (
                    "aggressive" in row_tags
                    or risk in ("destructive", "financial")):
                continue
            if wanted and not (wanted & row_tags):
                continue
            entries.append(row)
    # Stable de-duplication by payload while preserving file order.
    seen = set()
    unique = []
    for row in entries:
        key = (row["surface"], row["payload"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    if max_payloads is not None:
        unique = unique[:max(0, int(max_payloads))]
    return unique


def surfaces(root=None):
    return sorted(path.stem for path in _paths(None, root))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Load the YAML payload catalog")
    parser.add_argument("--surface")
    parser.add_argument("--tags", help="comma-separated tag filter")
    parser.add_argument("--profile", choices=PROFILES, default="standard")
    parser.add_argument("--max-payloads", type=int)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--list-surfaces", action="store_true")
    args = parser.parse_args(argv)
    if args.list_surfaces:
        print("\n".join(surfaces()))
        return 0
    try:
        rows = load(args.surface, tags=args.tags, profile=args.profile,
                    max_payloads=args.max_payloads)
    except PayloadError as exc:
        print(f"payload_lib: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(f"{row['surface']:12} {row['id']:30} {row['payload'][:100]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
