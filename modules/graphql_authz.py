#!/usr/bin/env python3
"""graphql_authz.py - field-level GraphQL authorization testing.

Methodology:
  * Schema introspection to find entry points (public, standard).
  * The same owner/tester/anonymous differential as modules/authz.py, applied to
    queries and mutations. GraphQL BOLA/BFLA is frequently missed by
    path-based scanners because every request is POST /graphql.
  * Evidence-first: capture the returned data object, not just a status.

Config (--graphql graphql.json), identities via --identities:

{
  "endpoint": "/graphql",
  "allow_state_change": false,
  "introspect": false,
  "queries": [
    {"name": "user", "query": "query($id:ID!){user(id:$id){id email role}}",
     "variables": {"id": "1"}, "expect": "owner_only"},
    {"name": "adminUsers", "query": "{adminUsers{id email}}",
     "expect": "admin_only"}
  ],
  "relay": {
    "query": "query($id:ID!){node(id:$id){... on User{id email}}}",
    "ids": ["VXNlcjox"],
    "id_variable": "id",
    "adjacent": 3
  },
  "pagination": [
    {"name": "users",
     "query": "query($first:Int){users(first:$first){edges{node{id}}}}",
     "variables": {"first": 1}, "limit_path": "first",
     "limits": [10, 100, 1000, 10000], "max_expected": 100}
  ]
}
"""
import base64
import json
from typing import List
from urllib.parse import urljoin

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

import identity

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []

INTROSPECTION = ("{__schema{queryType{name} mutationType{name} "
                 "types{name kind}}}")


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "graphql_authz", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _session(ident):
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)",
                      "Content-Type": "application/json"})
    s.headers.update(identity.headers(ident))
    return s


def _gql(url, query, variables, ident):
    try:
        r = _session(ident).post(
            url, json={"query": query, "variables": variables or {}},
            timeout=15, verify=False, allow_redirects=False)
    except Exception:  # noqa: BLE001
        return None
    try:
        return r.json()
    except Exception:  # noqa: BLE001
        return None


def _data(payload):
    if not isinstance(payload, dict):
        return None
    data = payload.get("data")
    return data if data else None


def _count_objects(data):
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        for key in ("edges", "nodes", "items", "results"):
            value = data.get(key)
            if isinstance(value, list):
                return len(value)
        # Connections are often nested under the field name:
        # {"users": {"edges": [...]}}
        counts = [_count_objects(value) for value in data.values()]
        return max(counts) if counts else 1
    return 0


def _relay_decode(global_id):
    try:
        raw = global_id.encode()
        raw += b"=" * (-len(raw) % 4)
        decoded = base64.urlsafe_b64decode(raw).decode("utf-8", "replace")
        if ":" in decoded:
            type_name, inner = decoded.split(":", 1)
            return type_name, inner
    except Exception:  # noqa: BLE001
        pass
    return None


def _relay_encode(type_name, inner):
    raw = f"{type_name}:{inner}".encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _test_relay(url, relay, owner, tester):
    query = relay.get("query")
    ids = relay.get("ids") or []
    var = relay.get("id_variable") or "id"
    adjacent = max(0, int(relay.get("adjacent") or 3))
    if not query or not ids:
        return
    for global_id in ids:
        base_data = _data(_gql(url, query, {var: global_id}, owner))
        if not base_data:
            continue
        decoded = _relay_decode(global_id)
        if decoded:
            type_name, inner = decoded
            finding("INFO", "GraphQL Relay global ID decoded", url,
                    f"{global_id} -> {type_name}:{inner}",
                    json.dumps(base_data)[:300])
            if inner.isdigit() and adjacent:
                changed = []
                for offset in range(1, adjacent + 1):
                    for candidate in (str(int(inner) + offset),
                                      str(max(0, int(inner) - offset))):
                        candidate_id = _relay_encode(type_name, candidate)
                        candidate_data = _data(_gql(
                            url, query, {var: candidate_id}, owner))
                        if candidate_data and candidate_data != base_data:
                            changed.append(candidate)
                if changed:
                    finding("MEDIUM", "GraphQL Relay ID enumeration",
                            url,
                            f"adjacent IDs returned different objects: {changed[:6]}",
                            json.dumps(base_data)[:300])
        if tester is not None:
            tester_data = _data(_gql(url, query, {var: global_id}, tester))
            if tester_data == base_data:
                finding("CRITICAL", "GraphQL Relay cross-account access",
                        url, f"tester received node {global_id}",
                        json.dumps(tester_data)[:400])
            elif tester_data:
                finding("MEDIUM", "GraphQL Relay cross-identity data differs",
                        url, f"node {global_id}",
                        json.dumps(tester_data)[:300])
        anonymous = _data(_gql(url, query, {var: global_id}, None))
        if anonymous == base_data:
            finding("CRITICAL", "GraphQL Relay unauthenticated access",
                    url, f"anonymous received node {global_id}",
                    json.dumps(anonymous)[:400])


def _test_pagination(url, specs, owner):
    for spec in specs or []:
        query = spec.get("query")
        if not query:
            continue
        variables = dict(spec.get("variables") or {})
        path = spec.get("limit_path") or "first"
        limits = spec.get("limits") or [10, 100, 1000, 10000]
        max_expected = int(spec.get("max_expected") or 100)
        name = spec.get("name") or path
        baseline_vars = {**variables, path: limits[0]}
        baseline_data = _data(_gql(url, query, baseline_vars, owner))
        baseline_count = _count_objects(baseline_data)
        for limit in limits[1:]:
            current = {**variables, path: limit}
            data = _data(_gql(url, query, current, owner))
            count = _count_objects(data)
            if count > max_expected and count > baseline_count:
                finding("MEDIUM", f"GraphQL pagination limit not enforced: {name}",
                        url, f"{path}={limit} returned {count} object(s)",
                        json.dumps(data)[:300])
                break


def run(targets: List[str], auth_token: str = None, identities: str = None,
        graphql: str = None):
    if not identities or not graphql:
        print("[SKIP] graphql_authz: need --identities and --graphql", flush=True)
        return []

    try:
        idents = identity.identities(identities)
        with open(graphql) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] graphql_authz: cannot read config: {e}", flush=True)
        return []
    owner, tester, admin = idents.get("owner"), idents.get("tester"), idents.get("admin")
    allow_state = cfg.get("allow_state_change") is True
    endpoint = cfg.get("endpoint", "/graphql")

    for base in targets:
        ok, why = probe_reachable(requests.Session(), base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue
        url = endpoint if endpoint.startswith(("http://", "https://")) else urljoin(base, endpoint)

        if cfg.get("introspect"):
            payload = _gql(url, INTROSPECTION, None, owner)
            if _data(payload) and "__schema" in (_data(payload) or {}):
                types = _data(payload)["__schema"].get("types", [])
                finding("INFO", "GraphQL introspection enabled", url,
                        f"{len(types)} types exposed",
                        json.dumps(_data(payload)["__schema"].get("mutationType")))

        for spec in cfg.get("queries", []):
            name = spec.get("name", "query")
            query = spec.get("query", "")
            if query.strip().lower().startswith("mutation") and not allow_state:
                print(f"[SKIP] graphql_authz: {name} is a mutation; "
                      f"needs allow_state_change", flush=True)
                continue

            expect = spec.get("expect", "owner_only")
            baseline = {"owner_only": owner, "admin_only": admin,
                        "authenticated": owner}.get(expect)
            if not baseline:
                print(f"[SKIP] graphql_authz: {name} has no baseline for "
                      f"expect={expect}", flush=True)
                continue

            variables = spec.get("variables") or {}
            base_payload = _gql(url, query, variables, baseline)
            base_data = _data(base_payload)
            if not base_data:
                print(f"[skip] graphql_authz: {name}: baseline returned no data",
                      flush=True)
                continue

            t_payload = _gql(url, query, variables, tester)
            t_data = _data(t_payload)
            if t_data == base_data:
                title = ("GraphQL cross-account access (BOLA)"
                         if expect == "owner_only"
                         else "GraphQL privilege escalation (BFLA)")
                finding("CRITICAL", f"{title}: {name}", url,
                        "tester received the baseline data object",
                        json.dumps(t_data)[:400])
            elif t_data:
                finding("MEDIUM", f"GraphQL cross-identity data differs: {name}",
                        url, "verify field-level exposure manually",
                        json.dumps(t_data)[:300])

            a_payload = _gql(url, query, variables, None)
            if _data(a_payload) == base_data:
                finding("CRITICAL", f"GraphQL unauthenticated access: {name}", url,
                        "anonymous request returned the baseline data object",
                        json.dumps(_data(a_payload))[:400])

        _test_relay(url, cfg.get("relay") or {}, owner, tester)
        _test_pagination(url, cfg.get("pagination") or [], owner)

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
