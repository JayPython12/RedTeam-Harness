#!/usr/bin/env python3
"""Typed tool registry and capability tiers.

``tools.yaml`` is the authoritative catalogue of harness tools. It carries
risk, maturity, scope requirements, tier, params metadata, and description.
The harness refuses selected modules that are absent from the registry when a
registry is configured; unknown tools are never dispatched.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import risk

DEFAULT_PATH = Path(__file__).resolve().with_name("tools.yaml")
TIERS = ("standard", "dangerous")
MATURITIES = ("stable", "standard", "experimental")


class ToolError(Exception):
    """Raised for an invalid or incomplete tool registry."""


def _bool(value, default=True):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(default)


class Registry:
    def __init__(self, path, tools):
        self.path = Path(path)
        self.tools = tools
        self._hash = None

    @classmethod
    def load(cls, path=DEFAULT_PATH):
        path = Path(path)
        if not path.is_file():
            raise ToolError(f"tool registry missing: {path}")
        try:
            import yaml
            data = yaml.safe_load(path.read_text()) or {}
        except Exception as exc:  # noqa: BLE001
            raise ToolError(f"cannot read tool registry {path}: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
            raise ToolError("tool registry needs a top-level tools mapping")
        tools = {}
        for name, raw in data["tools"].items():
            if not isinstance(raw, dict):
                raise ToolError(f"tool {name!r} must be a mapping")
            try:
                tool_risk = risk.normalize_risk(raw.get("risk", "state_change"))
            except ValueError as exc:
                raise ToolError(f"tool {name!r}: {exc}") from exc
            tier = str(raw.get("tier") or "standard").lower()
            if tier not in TIERS:
                raise ToolError(f"tool {name!r}: tier must be one of {TIERS}")
            maturity = str(raw.get("maturity") or "standard").lower()
            if maturity not in MATURITIES:
                raise ToolError(
                    f"tool {name!r}: maturity must be one of {MATURITIES}")
            tools[str(name)] = {
                "name": str(name),
                "description": str(raw.get("description") or "")[:300],
                "risk": tool_risk,
                "maturity": maturity,
                "requires_scope": _bool(raw.get("requires_scope", True)),
                "tier": tier,
                "params": dict(raw.get("params") or {}),
            }
        return cls(path, tools)

    def get(self, name):
        return self.tools.get(str(name))

    def names(self):
        return sorted(self.tools)

    def validate(self, modules=None, known=None):
        """Return (missing, unknown) registry coverage for module names.

        ``missing`` are requested/known modules absent from the registry.
        ``unknown`` are registry entries absent from the known harness modules.
        """
        if modules is None:
            modules = list(known) if known is not None else self.names()
        modules = [str(name) for name in modules]
        known_set = {str(name) for name in known} if known is not None else None
        missing = [name for name in modules if name not in self.tools]
        unknown = []
        if known_set is not None:
            unknown = [name for name in self.names() if name not in known_set]
        return missing, unknown

    def risk_for(self, name, args=None):
        tool = self.get(name)
        if tool is None:
            raise ToolError(f"tool not registered: {name}")
        base = risk.risk_for_module(name, args)
        return risk.max_risk(base, tool["risk"])

    def permits(self, name, mission, args=None):
        return mission.permits_module(name, self.risk_for(name, args))

    def hash(self):
        if self._hash is None:
            self._hash = hashlib.sha256(self.path.read_bytes()).hexdigest()
        return self._hash

    def summary(self):
        return {
            "registry": str(self.path),
            "hash": self.hash(),
            "tools": len(self.tools),
            "dangerous": sum(1 for t in self.tools.values()
                             if t["tier"] == "dangerous"),
        }


def _main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect or validate tools.yaml.")
    parser.add_argument("--registry", default=str(DEFAULT_PATH))
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--tool", help="show one tool")
    parser.add_argument("--validate", action="store_true",
                        help="check coverage against harness.MODULES")
    parser.add_argument("--mission", help="mission file for permission checks")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        registry = Registry.load(args.registry)
    except ToolError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    out = {"summary": registry.summary()}
    rc = 0
    if args.validate:
        try:
            import harness
            known = set(harness.MODULES)
        except Exception as exc:  # noqa: BLE001
            print(f"[!] cannot import harness modules: {exc}", file=sys.stderr)
            return 2
        missing, unknown = registry.validate(known=known)
        out["validation"] = {"missing": missing, "unknown": unknown,
                             "known": len(known)}
        if missing:
            rc = 1
    if args.mission:
        try:
            import mission
            m = mission.Mission.load(args.mission)
        except Exception as exc:  # noqa: BLE001
            print(f"[!] mission: {exc}", file=sys.stderr)
            return 2
        rows = []
        for name in registry.names():
            ok, reason = registry.permits(name, m)
            rows.append({"tool": name, "risk": registry.risk_for(name),
                         "allowed": ok, "reason": reason})
        out["mission"] = rows
        if any(not row["allowed"] for row in rows):
            rc = 1
    if args.list or (not args.tool and not args.validate and not args.mission):
        out["tools"] = [registry.tools[name] for name in registry.names()]
    if args.tool:
        tool = registry.get(args.tool)
        if tool is None:
            print(f"[!] unknown tool: {args.tool}", file=sys.stderr)
            return 2
        out["tool"] = {**tool, "effective_risk": registry.risk_for(args.tool)}
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        summary = out["summary"]
        print(f"registry: {summary['registry']}  tools={summary['tools']} "
              f"dangerous={summary['dangerous']}  sha256={summary['hash'][:16]}...")
        if args.validate:
            val = out["validation"]
            print(f"[{'PASS' if not val['missing'] else 'FAIL'}] coverage "
                  f"missing={val['missing'] or 'none'} unknown={val['unknown'] or 'none'}")
        for tool in out.get("tools") or []:
            print(f"{tool['name']:24} {tool['risk']:12} {tool['tier']:9} "
                  f"{tool['maturity']:12} scope={tool['requires_scope']}")
        if args.tool:
            tool = out["tool"]
            print(json.dumps(tool, indent=2, sort_keys=True))
        for row in out.get("mission") or []:
            print(f"[{'ALLOW' if row['allowed'] else 'DENY '}] {row['tool']:24} "
                  f"{row['risk']:12} {row['reason']}")
    return rc


if __name__ == "__main__":
    sys.exit(_main())
