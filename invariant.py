#!/usr/bin/env python3
"""invariant.py - small, explicit assertions for stateful flows.

Invariants describe what must stay true after a sequence or mutation:
totals, counts, uniqueness, status, and before/after equality. They are
deliberately data-only (no eval) so a flow config cannot execute code.
"""
from __future__ import annotations

import json
from typing import Iterable, List


def get_path(obj, path):
    cur = obj
    for part in str(path or "").split("."):
        if not part:
            continue
        if isinstance(cur, dict):
            if part not in cur:
                return None
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return cur


def _num(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def evaluate(body, assertions: Iterable[dict], baseline=None) -> List[dict]:
    """Return one result per assertion: pass/fail, actual, expected, reason."""
    results = []
    for assertion in assertions or []:
        op = str(assertion.get("op") or "").lower()
        path = assertion.get("path")
        expected = assertion.get("value")
        actual = get_path(body, path)
        ok, reason = False, ""

        if op == "equals":
            ok = actual == expected
            reason = "value differs"
        elif op == "not_equals":
            ok = actual != expected
            reason = "value unexpectedly equal"
        elif op in ("max", "min"):
            if _num(actual) and _num(expected):
                ok = actual <= expected if op == "max" else actual >= expected
            reason = f"expected {'<=' if op == 'max' else '>='} {expected}"
        elif op in ("count_max", "count_min"):
            if isinstance(actual, (list, dict, str)):
                size = len(actual)
                ok = size <= expected if op == "count_max" else size >= expected
            reason = f"expected count {'<=' if op == 'count_max' else '>='} {expected}"
        elif op == "unique":
            if isinstance(actual, list):
                keys = [json.dumps(item, sort_keys=True, default=str)
                        for item in actual]
                ok = len(keys) == len(set(keys))
            reason = "expected unique list items"
        elif op == "unchanged":
            before = (baseline or {}).get("body") if isinstance(baseline, dict) else baseline
            ok = get_path(before, path) == actual
            reason = "value changed across the flow"
        elif op == "changed":
            before = (baseline or {}).get("body") if isinstance(baseline, dict) else baseline
            ok = get_path(before, path) != actual
            reason = "value did not change across the flow"
        elif op == "delta":
            before = (baseline or {}).get("body") if isinstance(baseline, dict) else baseline
            base = get_path(before, path)
            def metric(v):
                if _num(v):
                    return v
                if isinstance(v, (list, dict, str)):
                    return len(v)
                return None
            am, bm = metric(actual), metric(base)
            if am is not None and bm is not None and _num(expected):
                ok = (am - bm) == expected
            reason = f"expected delta {expected}"
        else:
            reason = f"unknown op: {op}"

        results.append({"op": op, "path": path, "expected": expected,
                        "actual": actual, "ok": bool(ok), "reason": reason,
                        "severity": assertion.get("severity", "HIGH")})
    return results


def violations(results) -> List[dict]:
    return [r for r in results if not r["ok"]]
