#!/usr/bin/env python3
"""corpus.py - transaction normalization and cross-identity inventory.

Program-agnostic primitives inspired by corpus-analysis designs: fold request
instances onto logical endpoints, flatten parameters, extract who/what/which,
and aggregate by VALUE so access-control leads fall out of the corpus.

No network, no target assumptions: pure functions over dictionaries.

Transaction shape (all keys optional except method/url):

    {
      "id": "t1", "session": "s", "identity": "owner", "source": "browser",
      "request":  {"method": "GET", "url": "https://h/users/42",
                   "headers": {...}, "body": "..."},
      "response": {"status": 200, "headers": {...}, "body": "..."},
    }

Headers may be a dict or a list of {"name", "value"} pairs; duplicates are
preserved for list form.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qsl, urlparse

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEX_RE = re.compile(r"^[0-9a-f]{8,64}$", re.I)
NUMBER_RE = re.compile(r"^\d{1,}$")
DIGIT_RUN_RE = re.compile(r"\d{2,}")
ID_KEY_RE = re.compile(r"(^|[_-])(id|uuid|guid|pk|key)$", re.I)
CAMEL_ID_RE = re.compile(r"[a-z0-9]Id$")
JWT_RE = re.compile(r"^Bearer\s+([A-Za-z0-9_\-.]+)$", re.I)
GRAPHQL_RE = re.compile(r"\b(query|mutation|subscription)\b\s*([A-Za-z_]\w*)?")
GRAPHQL_SELECT_RE = re.compile(r"\{\s*([A-Za-z_]\w*)")
VERSION_SEG_RE = re.compile(r"^v\d+$", re.I)


def normalize_path(path):
    """Fold id-like path segments: /users/42 -> /users/{id}.

    Conservative on purpose: UUIDs, 8+ char hex with a digit, pure numbers,
    and 2+ digit runs in mixed segments. Version segments (v1, v2) are kept.
    """
    path = str(path or "/").split("?", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    out = []
    for segment in path.split("/"):
        if not segment:
            out.append(segment)
            continue
        if VERSION_SEG_RE.match(segment):
            out.append(segment)
        elif UUID_RE.match(segment):
            out.append("{uuid}")
        elif NUMBER_RE.match(segment):
            out.append("{id}")
        elif HEX_RE.match(segment) and any(c.isdigit() for c in segment):
            out.append("{hex}")
        elif DIGIT_RUN_RE.search(segment):
            out.append(DIGIT_RUN_RE.sub("{id}", segment))
        else:
            out.append(segment)
    normalized = "/".join(out)
    return normalized or "/"


def endpoint_key(method, url):
    """METHOD host/normalized/path - the logical endpoint."""
    parsed = urlparse(str(url or ""))
    host = parsed.netloc.lower()
    path = normalize_path(parsed.path or "/")
    return f"{str(method or 'GET').upper()} {host}{path}"


def _headers(request):
    headers = (request or {}).get("headers") or {}
    if isinstance(headers, dict):
        return {str(k).lower(): str(v) for k, v in headers.items()}
    pairs = {}
    for item in headers:
        if isinstance(item, dict) and item.get("name") is not None:
            pairs.setdefault(str(item["name"]).lower(), str(item.get("value", "")))
    return pairs


def _flatten(prefix, value, out):
    if isinstance(value, dict):
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            _flatten(name, item, out)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _flatten(f"{prefix}.{index}", item, out)
    else:
        out[prefix] = "" if value is None else str(value)


def flatten_params(transaction):
    """Return {"query": {name: value}, "body": {dotpath: value}}."""
    request = (transaction or {}).get("request") or {}
    parsed = urlparse(str(request.get("url") or ""))
    query = {}
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        query.setdefault(name, value)
    body = {}
    raw = request.get("body")
    content_type = _headers(request).get("content-type", "")
    if isinstance(raw, dict):
        _flatten("", raw, body)
    elif isinstance(raw, list):
        _flatten("", raw, body)
    elif isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if "json" in content_type or text[:1] in "{[":
            try:
                _flatten("", json.loads(text), body)
            except (ValueError, TypeError):
                body[""] = text[:500]
        elif "x-www-form-urlencoded" in content_type or "=" in text:
            for name, value in parse_qsl(text, keep_blank_values=True):
                body.setdefault(name, value)
        else:
            body[""] = text[:500]
    return {"query": query, "body": body}


def jwt_claims(transaction):
    """Read-only decode of a bearer JWT; no signature verification."""
    token = None
    for name in ("authorization", "x-access-token"):
        value = _headers((transaction or {}).get("request")).get(name)
        match = JWT_RE.match(value or "")
        if match:
            token = match.group(1)
            break
    if not token or token.count(".") < 2:
        return {}
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload.encode()))
    except Exception:  # noqa: BLE001
        return {}
    return claims if isinstance(claims, dict) else {}


def _graphql_root(transaction):
    request = (transaction or {}).get("request") or {}
    if "/graphql" not in str(request.get("url") or "").lower():
        return None
    raw = request.get("body")
    text = ""
    if isinstance(raw, dict):
        text = str(raw.get("query") or "")
    elif isinstance(raw, str):
        try:
            text = str(json.loads(raw).get("query") or "")
        except Exception:  # noqa: BLE001
            text = raw
    match = GRAPHQL_RE.search(text or "")
    if match and match.group(2):
        return match.group(2)
    select = GRAPHQL_SELECT_RE.search(text or "")
    return select.group(1) if select else None


def subjects(transaction):
    """Deterministic who/what/which: function, objects, role.

    Objects are ``resource:value`` pairs from id-shaped path segments, query
    parameters, and flattened body keys. Errs toward recall.
    """
    request = (transaction or {}).get("request") or {}
    url = str(request.get("url") or "")
    parsed = urlparse(url)
    objects = set()
    segments = [s for s in (parsed.path or "/").split("/") if s]
    for index in range(1, len(segments)):
        previous, current = segments[index - 1], segments[index]
        if UUID_RE.match(current) or HEX_RE.match(current) or NUMBER_RE.match(current):
            objects.add(f"{previous}:{current}")

    params = flatten_params(transaction)
    for scope in ("query", "body"):
        for name, value in params[scope].items():
            leaf = name.split(".")[-1]
            if (ID_KEY_RE.search(leaf) or CAMEL_ID_RE.search(leaf)) and value:
                objects.add(f"{leaf}:{value}")

    claims = jwt_claims(transaction)
    role = (transaction or {}).get("identity")
    if not role:
        for key in ("role", "roles", "scope", "scopes"):
            value = claims.get(key)
            if isinstance(value, list):
                value = ",".join(str(v) for v in value)
            if value:
                role = f"{key}={value}"
                break

    root = _graphql_root(transaction)
    key = endpoint_key(request.get("method"), url)
    function = f"{key}#{root}" if root else key
    return {"function": function, "objects": sorted(objects), "role": role or ""}


def dedup_key(signal):
    """Collapse one finding per logical endpoint + class + parameter."""
    return "|".join([
        str(signal.get("class") or "").lower(),
        str(signal.get("endpoint") or signal.get("endpointKey") or "").lower(),
        str(signal.get("param") or ""),
    ])


def inventory(transactions):
    """Aggregate subjects by VALUE across the corpus.

    Returns objects (value -> roles/functions/transactions), cross_role_objects,
    cross_role_functions, and per-role value indexes.
    """
    objects = {}
    functions = {}
    for tx in transactions or []:
        identifier = str(tx.get("id") or "")
        info = subjects(tx)
        role = info["role"]
        function = info["function"]
        entry = functions.setdefault(function, {"roles": set(), "transactions": []})
        if role:
            entry["roles"].add(role)
        if identifier:
            entry["transactions"].append(identifier)
        for obj in info["objects"]:
            record = objects.setdefault(obj, {
                "roles": set(), "functions": set(), "transactions": []})
            if role:
                record["roles"].add(role)
            record["functions"].add(function)
            if identifier:
                record["transactions"].append(identifier)

    def _plain(mapping):
        out = {}
        for key, value in mapping.items():
            record = {
                "roles": sorted(value.get("roles", ())),
                "transactions": list(value.get("transactions", ()))[:50],
            }
            if value.get("functions"):
                record["functions"] = sorted(value["functions"])
            out[key] = record
        return out

    cross_objects = {key: sorted(value["roles"]) for key, value in objects.items()
                     if len(value["roles"]) > 1}
    cross_functions = {key: sorted(value["roles"]) for key, value in functions.items()
                       if len(value["roles"]) > 1}
    return {
        "objects": _plain(objects),
        "functions": _plain(functions),
        "cross_role_objects": dict(sorted(cross_objects.items())),
        "cross_role_functions": dict(sorted(cross_functions.items())),
    }


def value_occurrences(transactions, value):
    """Every transaction and field carrying ``value`` (pivot from artifact)."""
    value = str(value)
    hits = []
    for tx in transactions or []:
        identifier = str(tx.get("id") or "")
        request = (tx.get("request") or {})
        where = []
        if value in str(request.get("url") or ""):
            where.append("url")
        for scope, params in flatten_params(tx).items():
            for name, item in params.items():
                if value in str(item):
                    where.append(f"{scope}.{name}")
        for name, item in _headers(request).items():
            if value in str(item):
                where.append(f"header.{name}")
        if where:
            hits.append({"transaction": identifier, "fields": where})
    return hits


def untested_endpoints(transactions, discovered):
    """Endpoints discovered by crawl/JS but never requested."""
    seen = {endpoint_key((tx.get("request") or {}).get("method"),
                         (tx.get("request") or {}).get("url"))
            for tx in transactions or []}
    out = []
    for item in discovered or []:
        method = "GET"
        url = str(item)
        if " " in url:
            method, url = url.split(" ", 1)
        key = endpoint_key(method, url)
        if key not in seen:
            out.append(key)
    return out


def _load_json(path):
    with open(path) as handle:
        return json.load(handle)


def _main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(
        description="Normalize transactions and build a cross-identity inventory.")
    parser.add_argument("--transactions", required=True,
                        help="JSON list of transactions (or {transactions: [...]})")
    parser.add_argument("--discovered",
                        help="JSON list or text file of discovered endpoints")
    parser.add_argument("--value", help="pivot: report where this value occurs")
    parser.add_argument("-o", "--out", help="write JSON result")
    args = parser.parse_args(argv)

    try:
        data = _load_json(args.transactions)
    except (OSError, ValueError) as exc:
        print(f"[!] cannot read transactions: {exc}")
        return 2
    transactions = data.get("transactions") if isinstance(data, dict) else data
    if not isinstance(transactions, list):
        print("[!] transactions file must contain a list")
        return 2

    result = {"transactions": len(transactions)}
    result.update(inventory(transactions))
    if args.discovered:
        try:
            discovered = _load_json(args.discovered)
        except (OSError, ValueError):
            with open(args.discovered) as handle:
                discovered = [line.strip() for line in handle
                              if line.strip() and not line.startswith("#")]
        result["untested_endpoints"] = untested_endpoints(transactions, discovered)
    if args.value:
        result["value_occurrences"] = value_occurrences(transactions, args.value)

    payload = json.dumps(result, indent=2, sort_keys=True, default=str)
    if args.out:
        with open(args.out, "w") as handle:
            handle.write(payload + "\n")
        print(f"[ok] wrote {args.out}")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(_main())
