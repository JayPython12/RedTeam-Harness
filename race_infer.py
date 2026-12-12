#!/usr/bin/env python3
"""race_infer.py - draft race configs from observed state-changing traffic.

Finds a successful one-shot POST (checkout, redeem, claim, transfer, ...) in
the store, pairs it with a plausible GET state read, and emits an inert
race.json draft:

    "allow_state_change": false, "expect_successes": 1

Review the body, read path, and invariant before enabling state changes.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

import transactions

ONE_SHOT = re.compile(
    r"(checkout|redeem|claim|apply|transfer|withdraw|pay|purchase|order|"
    r"vote|invite|subscribe|book|reserve|refund|consume|use|cancel)", re.I)
READ_HINTS = re.compile(
    r"(order|history|balance|wallet|credit|point|basket|cart|inventory|"
    r"account|status|limit|quota)", re.I)
SKIP_BODY = re.compile(r"(password|passwd|secret|token|authorization)", re.I)
MAX_PLANS = 5


def _json(text):
    try:
        value = json.loads(text or "")
    except Exception:  # noqa: BLE001
        return None
    return value


def _read_candidates(store, path):
    rows = [r for r in store.routes()
            if r["method"] in ("GET", "HEAD") and READ_HINTS.search(r["path"])]
    # Prefer order/history for checkout-ish paths, balance/credit otherwise.
    if re.search(r"(checkout|order|purchase|book|reserve)", path, re.I):
        rows.sort(key=lambda r: (0 if re.search(r"(order|history)", r["path"],
                                                re.I) else 1, r["path"]))
    else:
        rows.sort(key=lambda r: (0 if re.search(r"(balance|wallet|credit|point)",
                                                r["path"], re.I) else 1,
                                 r["path"]))
    return rows[0]["path"] if rows else None


def _draft_invariant(read_path, action_path):
    if not read_path:
        return []
    if re.search(r"(balance|wallet|credit|point|quota|limit|inventory)",
                 read_path, re.I):
        return [{"op": "delta", "path": "balance", "value": -1,
                 "severity": "HIGH"}]
    if re.search(r"(order|history)", read_path, re.I):
        return [{"op": "delta", "path": "data", "value": 1,
                 "severity": "HIGH"}]
    return [{"op": "changed", "path": "data", "severity": "HIGH"}]


def build_plans(store, limit=MAX_PLANS):
    plans = []
    seen = set()
    for tx in store.transactions():
        if (tx.get("method") or "").upper() not in ("POST", "PUT", "PATCH"):
            continue
        status = tx.get("status") or 0
        if not (200 <= status < 300):
            continue
        url = tx.get("url") or ""
        path = urlparse(url).path or "/"
        if not ONE_SHOT.search(path) or path in seen:
            continue
        body = _json(tx.get("request_body"))
        if not isinstance(body, dict) or SKIP_BODY.search(
                tx.get("request_body") or ""):
            continue
        seen.add(path)
        read_path = _read_candidates(store, path)
        invariants = _draft_invariant(read_path, path)
        plan = {
            "allow_state_change": False,
            "concurrency": 4,
            "requests": [{
                "method": (tx.get("method") or "POST").upper(),
                "path": path,
                "body": body,
                "expect_successes": 1,
            }],
            "_note": "draft only; review body/read path/invariant, then set "
                     "allow_state_change to true",
            "_source": tx.get("source"),
        }
        if read_path:
            plan["requests"][0]["read"] = {"method": "GET", "path": read_path}
            plan["requests"][0]["invariants"] = invariants
        plans.append(plan)
        if len(plans) >= limit:
            break
    return plans


def main(argv=None):
    ap = argparse.ArgumentParser(description="Draft race configs from transactions")
    ap.add_argument("--store", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--limit", type=int, default=MAX_PLANS)
    args = ap.parse_args(argv)

    store = transactions.Store(args.store)
    try:
        plans = build_plans(store, limit=args.limit)
    finally:
        store.close()
    if not plans:
        print("[race-infer] no one-shot POST found in the store")
        return 1
    output = {**plans[0], "allow_state_change": False}
    Path(args.output).write_text(json.dumps(output, indent=2) + "\n")
    print(f"[race-infer] wrote draft to {args.output} "
          f"({len(plans)} candidate(s); allow_state_change remains false)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
