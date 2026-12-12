#!/usr/bin/env python3
"""flow_infer.py - draft a flow config from observed transactions.

Groups transactions by identity/source, finds response scalars (ids, uuids)
that reappear in a later request path or JSON body, and emits a step sequence
with `{variable}` substitutions and `extract` maps.

The draft is inert (`allow_state_change: false`) and contains no discovered
flows until an operator reviews it.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

import transactions

SKIP_BODY = re.compile(r"(password|passwd|secret|token|authorization)", re.I)
MAX_STEPS = 6
LOOKAHEAD = 8


def _scalars(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}{key}"
            if isinstance(value, (dict, list)):
                out.update(_scalars(value, path + "."))
            elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
                if str(value) and len(str(value)) <= 80:
                    out[path] = str(value)
    elif isinstance(obj, list) and obj and len(obj) <= 20:
        out.update(_scalars(obj[0], prefix))
    return out


def _json(text):
    try:
        value = json.loads(text or "")
    except Exception:  # noqa: BLE001
        return None
    return value


def _var_name(path):
    name = re.sub(r"[^A-Za-z0-9_]+", "_", path).strip("_").lower()
    return name or "value"


def _subst(value, mapping):
    if isinstance(value, dict):
        return {k: _subst(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [_subst(v, mapping) for v in value]
    if isinstance(value, str):
        for var, val in sorted(mapping.items(), key=lambda kv: -len(kv[1])):
            value = value.replace(val, "{" + var + "}")
    return value


def build_flows(store, limit: int = 5):
    txs = store.transactions()
    groups = {}
    for tx in txs:
        groups.setdefault((tx.get("identity"), tx.get("source")), []).append(tx)

    flows = []
    for _key, rows in groups.items():
        rows.sort(key=lambda r: r["id"])
        for i, tx in enumerate(rows):
            body = _json(tx.get("response_body"))
            if not isinstance(body, dict):
                continue
            values = _scalars(body)
            if not values:
                continue
            mapping, steps = {}, []
            response_values = {}
            used = False
            for j in range(i, min(i + MAX_STEPS, len(rows))):
                row = rows[j]
                if j > i and (row["id"] - rows[j - 1]["id"]) > LOOKAHEAD:
                    break
                url = row.get("url") or ""
                req_body = row.get("request_body") or ""
                if SKIP_BODY.search(req_body):
                    break
                if j > i:
                    matched = {var: val for var, val in response_values.items()
                               if val in url or val in req_body}
                    if not matched:
                        continue
                    mapping.update(matched)
                    used = True
                path = urlparse(url).path or "/"
                query = urlparse(url).query
                if query:
                    path += "?" + query
                body_json = _json(req_body)
                step = {
                    "id": f"step{len(steps) + 1}",
                    "method": row.get("method") or "GET",
                    "path": _subst(path, mapping),
                }
                if isinstance(body_json, dict):
                    step["body"] = _subst(body_json, mapping)
                resp = _json(row.get("response_body"))
                if isinstance(resp, dict):
                    extracted = {}
                    for var, val in _scalars(resp).items():
                        if val in mapping.values():
                            continue
                        name = _var_name(var)
                        if name in mapping:
                            name = f"{name}_{len(steps)}"
                        extracted[name] = var
                        response_values[name] = val
                    if extracted:
                        step["extract"] = extracted
                steps.append(step)
            if used and len(steps) >= 2:
                flows.append({"name": f"inferred-{len(flows) + 1}",
                              "steps": steps,
                              "expect": "reject_final",
                              "invariants": []})
            if len(flows) >= limit:
                break
        if len(flows) >= limit:
            break
    return flows


def main(argv=None):
    ap = argparse.ArgumentParser(description="Infer flow sequences from transactions")
    ap.add_argument("--store", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--limit", type=int, default=5)
    args = ap.parse_args(argv)

    store = transactions.Store(args.store)
    try:
        flows = build_flows(store, limit=args.limit)
    finally:
        store.close()
    cfg = {"allow_state_change": False, "flows": flows}
    Path(args.output).write_text(json.dumps(cfg, indent=2) + "\n")
    print(f"[flow-infer] wrote {len(flows)} draft flow(s) to {args.output}")
    return 0 if flows else 1


if __name__ == "__main__":
    sys.exit(main())
