#!/usr/bin/env python3
"""object_plan.py - draft an objects.json config from observed traffic.

`objects` (object_factory) already performs create-as-owner -> read-as-tester
-> cleanup with hard gates. This tool removes the manual config step by
finding a successful POST with a JSON body and a matching numeric GET route.

The draft is intentionally inert:

    "confirm": false, "allow_state_change": false

Review the body/paths, then enable both gates to run it.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

import transactions

ID_KEYS = ("id", "_id", "uuid", "ID", "orderId", "objectId", "basketId")
SKIP_PATH = re.compile(
    r"(login|logout|register|signup|verify|password|token|session|oauth|"
    r"auth|upload|import|reset|delete|remove)", re.I)
NUMERIC = re.compile(r"/\d+(?=/|$)")


def _json_obj(text):
    try:
        value = json.loads(text or "")
    except Exception:  # noqa: BLE001
        return None
    return value if isinstance(value, dict) else None


def _find_id(obj, prefix=""):
    if isinstance(obj, dict):
        for key in ID_KEYS:
            if key in obj and obj[key] not in (None, ""):
                return f"{prefix}{key}"
        for key, value in obj.items():
            found = _find_id(value, f"{prefix}{key}.")
            if found:
                return found
    elif isinstance(obj, list) and obj:
        return _find_id(obj[0], prefix)
    return None


def _read_template(path):
    if not NUMERIC.search(path):
        return None
    return NUMERIC.sub("/{id}", path, count=1)


def build_plan(store, owner="owner", tester="tester"):
    txs = store.transactions()
    routes = store.routes()
    get_paths = [r["path"] for r in routes if r["method"] in ("GET", "HEAD")]
    for tx in txs:
        method = (tx.get("method") or "").upper()
        status = tx.get("status") or 0
        if method != "POST" or not (200 <= status < 300):
            continue
        path = urlparse(tx.get("url") or "").path
        if not path or SKIP_PATH.search(path):
            continue
        body = _json_obj(tx.get("request_body"))
        if not body or any(k.lower() in ("password", "token", "secret")
                           for k in body):
            continue
        response = _json_obj(tx.get("response_body"))
        id_path = _find_id(response or {})
        if not id_path:
            continue

        read_path = None
        for candidate in get_paths:
            if candidate.rstrip("/") == path.rstrip("/") + "/{id}":
                read_path = candidate
                break
            if candidate.startswith(path.rstrip("/") + "/"):
                read_path = _read_template(candidate)
                if read_path:
                    break
        if not read_path:
            continue

        return {
            "confirm": False,
            "allow_state_change": False,
            "owner": owner,
            "tester": tester,
            "anonymous": True,
            "max_objects": 1,
            "create": {
                "method": "POST",
                "path": path,
                "json": body,
                "id_path": id_path,
                "expect": [200, 201],
            },
            "read": {"method": "GET", "path": read_path},
            "cleanup": True,
            "_source": tx.get("source"),
            "_note": "draft only; review body/paths, then set confirm and "
                     "allow_state_change to true",
        }
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Draft an objects.json config")
    ap.add_argument("--store", required=True, help="transactions.db")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--owner", default="owner")
    ap.add_argument("--tester", default="tester")
    args = ap.parse_args(argv)

    store = transactions.Store(args.store)
    try:
        plan = build_plan(store, owner=args.owner, tester=args.tester)
    finally:
        store.close()
    if not plan:
        print("[object-plan] no create/read pair found in the store")
        return 1
    Path(args.output).write_text(json.dumps(plan, indent=2) + "\n")
    print(f"[object-plan] draft written to {args.output} "
          f"(confirm/allow_state_change remain false)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
