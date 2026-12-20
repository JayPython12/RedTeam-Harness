#!/usr/bin/env python3
"""har_ingest.py - import Burp/mitmproxy/Chrome HAR traffic into the harness.

Normalises every entry into the shared transaction store and emits the same
routes.json/endpoints.txt shape as discover_http.py, so existing modules can
consume real engagement traffic without a new crawler.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

import runtime_harvest as runtime

try:
    from modules._differential import probe_reachable  # noqa: F401
except Exception:  # noqa: BLE001
    probe_reachable = None


def _headers(items):
    out = {}
    for item in items or []:
        if isinstance(item, dict) and "name" in item:
            out[str(item["name"])] = str(item.get("value", ""))
    return out


def _resource_type(entry):
    rt = entry.get("_resourceType") or entry.get("resourceType")
    if rt in ("xhr", "fetch", "websocket", "document"):
        return rt
    mime = ((entry.get("response") or {}).get("content") or {}).get("mimeType", "")
    if "json" in mime:
        return "xhr"
    if "html" in mime:
        return "document"
    return None


def load_har(path):
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict) and "log" in data:
        return (data["log"].get("entries") or [])
    if isinstance(data, list):
        return data
    return []


def ingest(path, store=None, scope=None, target=None):
    entries = load_har(path)
    if not entries:
        return [], []

    first_url = ((entries[0].get("request") or {}).get("url") or "")
    host = urlparse(target or first_url).hostname or ""
    endpoints, routes = set(), []
    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = req.get("method") or "GET"
        url = req.get("url") or ""
        if not url:
            continue
        if scope is not None:
            if not scope.permits_url(url):
                continue
        elif urlparse(url).hostname != host:
            continue

        post_data = ((req.get("postData") or {}).get("text")
                     or (req.get("postData") or {}).get("params"))
        resource = _resource_type(entry)
        route = runtime.route_from_request(host, method, url, post_data, resource)
        if route:
            route["source"] = "har"
            routes.append(route)
            endpoints.add(route["path"])

        if store is not None:
            content = (resp.get("content") or {})
            body = content.get("text")
            if body is None and content.get("encoding") == "base64":
                body = "<base64>"
            store.record(
                method=method, url=url, status=resp.get("status"),
                request_headers=_headers(req.get("headers")),
                request_body=post_data,
                response_headers=_headers(resp.get("headers")),
                response_body=body, source="har",
                resource_type=resource)

    routes = runtime._dedupe(routes)
    if store is not None:
        store.add_routes(routes)
        store.derive_routes()
    return sorted(endpoints), routes


def main(argv=None):
    ap = argparse.ArgumentParser(description="Import HAR traffic into the harness")
    ap.add_argument("-i", "--input", required=True, help="HAR file")
    ap.add_argument("-o", "--output", required=True, help="output directory")
    ap.add_argument("--store", help="SQLite store (default: <output>/transactions.db)")
    ap.add_argument("--scope", help="scope YAML/JSON")
    ap.add_argument("--unscoped", "--no-scope", dest="unscoped",
                    action="store_true",
                    help="explicit open assessment (no in_scope host allowlist)")
    ap.add_argument("--target", help="base/target URL for host filtering")
    args = ap.parse_args(argv)

    sc = None
    if args.scope or args.unscoped:
        import scope as scope_mod
        try:
            sc = scope_mod.resolve_scope(args.scope, args.unscoped,
                                         engagement="har-ingest")
        except Exception as e:  # noqa: BLE001
            print(f"[SCOPE] {e}", file=sys.stderr)
            return 2
        print(f"[SCOPE] {sc.summary()}", file=sys.stderr)
        if sc.unscoped:
            print("[SCOPE] open mode: no in_scope host allowlist", file=sys.stderr)

    store_path = args.store or str(Path(args.output) / "transactions.db")
    import transactions
    store = transactions.Store(store_path)
    try:
        endpoints, routes = ingest(args.input, store=store, scope=sc,
                                   target=args.target)
    finally:
        summary = store.summary()
        store.close()

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "endpoints.txt").write_text(
        "\n".join(endpoints) + ("\n" if endpoints else ""))
    target = args.target or (routes[0]["path"] if routes else "")
    (out / "routes.json").write_text(json.dumps(
        {"target": target, "routes": routes}, indent=2))
    print(f"[HAR] {summary['transactions']} transactions, "
          f"{len(endpoints)} endpoints, {len(routes)} routes -> {store_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
