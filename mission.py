#!/usr/bin/env python3
"""Machine-readable mission/ROE for an engagement.

``scope.yaml`` answers "which hosts may I touch?".  A mission answers "what
am I allowed to do, under which risk approvals, with which stop conditions and
budget?".  The harness refuses to start a mission that fails preflight.

Example fields (see ``mission.example.yaml``)::

    engagement: acme-web
    authorization: "Bugcrowd engagement #123, signed 2026-01-01"
    scope: scope.yaml
    allowed_risk: [read, oob]
    allowed_modules: []          # empty = all selected modules
    stop_file: mission.stop
    budget: {max_requests: 20000, max_seconds: 7200}
    data_handling: "synthetic records only; no PII in reports"
    contacts: {emergency: "security@example", abort_phrase: "blue canary"}
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import scope as scope_mod
import risk as risk_mod

try:
    import yaml
except Exception:  # pragma: no cover
    yaml = None


class MissionError(Exception):
    """Raised when a mission file is missing, invalid, or unsafe."""


class StopRequested(Exception):
    """Raised when the operator stop file appears."""


class BudgetExceeded(Exception):
    """Raised when the mission request/time budget is exhausted."""


def _read(path):
    path = Path(path)
    text = path.read_text()
    if path.suffix.lower() in (".yaml", ".yml"):
        if yaml is None:
            raise MissionError("PyYAML is required to read YAML missions")
        data = yaml.safe_load(text) or {}
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise MissionError("mission file must contain a mapping")
    return data


def _resolve(base, value):
    path = Path(str(value))
    return path if path.is_absolute() else (Path(base).parent / path)


class Mission:
    def __init__(self, path, raw, scope, scope_path=None):
        self.path = Path(path)
        self.raw = dict(raw)
        self.scope = scope
        self.unscoped = bool(getattr(scope, "unscoped", False))
        self.scope_path = Path(scope_path) if scope_path else None
        self.engagement = str(raw.get("engagement") or "")
        self.authorization = str(raw.get("authorization") or "")
        self.allowed_risk = risk_mod.normalize_many(raw.get("allowed_risk") or ["read"])
        modules = raw.get("allowed_modules")
        if isinstance(modules, str):
            modules = [part.strip() for part in modules.split(",") if part.strip()]
        self.allowed_modules = {str(m).strip() for m in modules} if modules else None
        self.stop_file = _resolve(self.path, raw.get("stop_file") or "mission.stop")
        budget = raw.get("budget") or {}
        self.max_requests = int(budget.get("max_requests") or 0)
        self.max_seconds = float(budget.get("max_seconds") or 0)
        self.data_handling = str(raw.get("data_handling") or "")
        self.contacts = dict(raw.get("contacts") or {})
        self.abort_phrase = str(raw.get("abort_phrase") or "")
        self.notes = str(raw.get("notes") or "")
        self.started_at = None
        self.request_count = 0

    @classmethod
    def load(cls, path):
        path = Path(path)
        if not path.is_file():
            raise MissionError(f"mission file not found: {path}")
        raw = _read(path)
        raw_open = raw.get("unscoped", raw.get("unrestricted", raw.get("open", False)))
        if isinstance(raw_open, str):
            raw_open = raw_open.strip().lower() in ("1", "true", "yes", "on")
        open_mode = bool(raw_open)
        mode = str(raw.get("mode") or "").strip().lower()
        if mode in ("open", "unscoped", "unrestricted"):
            open_mode = True
        elif mode in ("scoped", "enforced", "restricted"):
            if open_mode:
                raise MissionError("mission mode 'scoped' conflicts with unscoped: true")
        elif mode:
            raise MissionError(
                f"unknown mission mode {mode!r}; use 'scoped' or 'open'")
        scope_value = raw.get("scope") or raw.get("scope_file")
        if scope_value:
            scope_path = _resolve(path, scope_value)
            try:
                scope = scope_mod.Scope.load(scope_path)
            except Exception as exc:  # noqa: BLE001
                raise MissionError(
                    f"cannot load mission scope {scope_path}: {exc}") from exc
            if open_mode and not scope.unscoped:
                raise MissionError(
                    "mission is unscoped/open but its scope file is scoped; "
                    "set mode: open in the scope file or remove mission.unscoped")
        elif open_mode:
            scope_path = None
            scope = scope_mod.Scope(
                engagement=str(raw.get("engagement") or "unscoped"),
                unscoped=True)
        else:
            raise MissionError(
                "mission.scope is required (or set mode: open / "
                "unscoped: true for an explicit open assessment)")
        return cls(path, raw, scope, scope_path)

    def preflight(self, strict=True):
        reasons = []
        if strict and not self.authorization.strip():
            reasons.append("authorization is required (contract/ticket reference)")
        if not self.scope.unscoped and not self.scope.in_scope:
            reasons.append("scope.in_scope is empty (set scope mode: open for an unscoped assessment)")
        if not self.allowed_risk:
            reasons.append("allowed_risk is empty (default is read-only, not none)")
        if self.max_requests < 0 or self.max_seconds < 0:
            reasons.append("budget values cannot be negative")
        if self.stop_file.exists():
            reasons.append(f"stop file already present: {self.stop_file}")
        return (not reasons), reasons

    def start(self):
        self.started_at = time.monotonic()

    def elapsed(self):
        return 0.0 if self.started_at is None else time.monotonic() - self.started_at

    def check_stop(self):
        if self.stop_file.exists():
            try:
                reason = self.stop_file.read_text().strip()
            except OSError:
                reason = ""
            raise StopRequested(
                f"mission stop requested ({self.stop_file})"
                + (f": {reason[:200]}" if reason else ""))

    def check_budget(self):
        if self.max_seconds and self.elapsed() > self.max_seconds:
            raise BudgetExceeded(
                f"mission time budget exceeded ({self.elapsed():.1f}s > {self.max_seconds:g}s)")
        if self.max_requests and self.request_count >= self.max_requests:
            raise BudgetExceeded(
                f"mission request budget exhausted ({self.request_count}/{self.max_requests})")

    def on_request(self):
        # Check before incrementing so max_requests=N actually permits N calls.
        self.check_budget()
        self.request_count += 1

    def permits_module(self, name, risk, extra_allowed=None):
        name = str(name or "").strip().lower()
        if self.allowed_modules is not None and name not in self.allowed_modules:
            return False, f"module {name!r} is not in mission.allowed_modules"
        allowed = set(self.allowed_risk)
        if extra_allowed:
            allowed |= {risk_mod.normalize_risk(r) for r in extra_allowed}
        if risk_mod.normalize_risk(risk) not in allowed:
            return False, (f"module {name!r} requires risk {risk!r}; "
                           f"allowed={sorted(allowed)}")
        return True, "allowed"

    def hash(self):
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def summary(self):
        lines = [
            f"engagement={self.engagement or '(unnamed)'}",
            f"authorization={self.authorization or '(missing)'}",
            f"scope={self.scope.summary()}",
            f"allowed_risk={sorted(self.allowed_risk)}",
            f"allowed_modules={sorted(self.allowed_modules) if self.allowed_modules else '(all selected)'}",
            f"stop_file={self.stop_file}",
            f"budget=max_requests:{self.max_requests or 'unbounded'} "
            f"max_seconds:{self.max_seconds or 'unbounded'}",
        ]
        if self.data_handling:
            lines.append(f"data_handling={self.data_handling}")
        return "\n".join(lines)


def _main(argv=None):
    parser = argparse.ArgumentParser(description="Validate or inspect a mission file.")
    parser.add_argument("--mission", required=True, help="mission YAML/JSON")
    parser.add_argument("--validate", action="store_true", help="run preflight checks")
    parser.add_argument("--summary", action="store_true", help="print mission summary")
    parser.add_argument("--check-module", help="check a module name against the mission")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    try:
        m = Mission.load(args.mission)
    except Exception as exc:  # noqa: BLE001
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    out = {"mission": str(m.path), "hash": m.hash(), "summary": m.summary()}
    rc = 0
    if args.validate or not (args.summary or args.check_module):
        ok, reasons = m.preflight()
        out["preflight"] = {"ok": ok, "reasons": reasons}
        rc = 0 if ok else 1
        if not args.json:
            print(f"[{'PASS' if ok else 'FAIL'}] mission preflight")
            for reason in reasons:
                print(f"  - {reason}")
    if args.check_module:
        r = risk_mod.risk_for_module(args.check_module)
        ok, reason = m.permits_module(args.check_module, r)
        out["module"] = {"name": args.check_module, "risk": r,
                         "allowed": ok, "reason": reason}
        rc = 0 if ok else 1
        if not args.json:
            print(f"[{'ALLOW' if ok else 'DENY '}] {args.check_module} "
                  f"risk={r} — {reason}")
    if args.summary:
        if not args.json:
            print(m.summary())
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    sys.exit(_main())
