#!/usr/bin/env python3
"""discover_http.py - harvest endpoints and emit harness seed configs.

Sources: page HTML (links, scripts, forms, inline JS), JS bundles and lazy
chunks, webpack/Vite manifests, OpenAPI/Swagger, GraphQL introspection,
sitemap, robots.

The JS pass records method + path + parameter candidates, not just strings,
so the result can seed authz/idor/injection modules directly.

Methodology follows the static-harvest ideas in ARTEX's api-recon skill
(github.com/BaaRai/ARTEX, AGPL-3.0): bounded same-origin chunk crawl,
manifest expansion, anchor-window parameter extraction. Reimplemented here
independently; no ARTEX code is copied.

Outputs (in -o DIR):
  endpoints.txt       one path per line
  routes.json         [{method, path, transport, params, source}]
  authz.json          authenticated-only seed requests for modules/authz.py
  graphql_fields.json query/mutation fields (when introspection succeeds)
  discovery.json      summary

Usage:
  python3 discover_http.py -t https://api.example -o ./discovery
"""
import argparse
import json
import os
import re
import sys
from collections import deque
from urllib.parse import parse_qsl, urljoin, urlparse

import requests

import identity

STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
          ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4")
OPENAPI = ["/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs",
           "/v1/api-docs", "/openapi.yaml", "/swagger.yaml"]
GRAPHQL = ["/graphql", "/api/graphql", "/gql", "/v1/graphql"]
INTROSPECTION = ("{__schema{queryType{name} mutationType{name} "
                 "types{name kind fields{name}}}}")
INTROSPECTION_MIN = "{__schema{types{name kind}}}"

# Common frontend manifests that list lazy chunks.
MANIFESTS = ["/manifest.json", "/asset-manifest.json", "/manifest.webmanifest",
             "/static/manifest.json"]
MAX_JS_FILES = 40
MAX_JS_BYTES = 2_000_000
MAX_JS_TOTAL = 12_000_000

JUNK_PREFIX = ("/_next/", "/_error", "/_app", "/404", "/SENTRY")
JUNK_EXACT = {"/_next", "/_head", "/_index", "/_not-found", "/_tree",
              "/_app", "/_error", "/_document", "/_b"}

VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}

# A quoted URL that is either absolute or rooted at "/".
URL_PAT = r"""(?P<q>["'`])(?P<url>(?:https?://[^"'`\s]+|/[A-Za-z0-9_\-./?=&${}:%~+]*))(?P=q)"""

CALL_RE = re.compile(
    r"""(?P<kind>fetch|axios(?:\.(?:get|post|put|patch|delete|head))?|request|"""
    r"""http\.(?:get|post|put|patch|delete)|xhr\.(?:get|post))"""
    r"""\s*\(\s*""" + URL_PAT + r"""(?=(?P<rest>.{0,260}))""", re.S | re.I)
OPEN_RE = re.compile(
    r"""\.open\s*\(\s*["'](?P<method>GET|POST|PUT|PATCH|DELETE|HEAD)["']\s*,\s*"""
    + URL_PAT, re.S | re.I)
URL_KEY_RE = re.compile(
    r"""(?:url|endpoint|uri)\s*:\s*""" + URL_PAT, re.S | re.I)
# var = base + `/api/x`   -> remember the path for later var.get()
ASSIGN_RE = re.compile(
    r"""(?P<var>(?:this\.)?[A-Za-z_$][\w$]*)\s*=\s*[^;\n]{0,180}?"""
    + URL_PAT, re.S | re.I)
CALL_VAR_RE = re.compile(
    r"(?:http|client|api|axios|request|service|\$http)(?:\.\w+)?\."
    r"(?P<method>get|post|put|patch|delete|head)\s*\(\s*"
    r"(?P<var>(?:this\.)?[\w$.]+)\s*[,)]", re.I)
# Angular/Vue-style clients: this.http.get(this.hostServer + `/api/x`)
CLIENT_RE = re.compile(
    r"(?:http|client|api|axios|request|service|\$http)(?:\.\w+)?\."
    r"(?P<method>get|post|put|patch|delete|head)"
    r"(?:\s*<[^>]{0,80}>)?\s*\((?P<pre>[^()]{0,220}?)"
    + URL_PAT, re.S | re.I)
# fetch(this.base + "/api/x", {method:"POST"})
FETCH_ANY_RE = re.compile(
    r"""fetch\s*\((?P<pre>[^()]{0,220}?)""" + URL_PAT
    + r"""(?=(?P<rest>.{0,220}))""", re.S | re.I)
PARAM_RE = re.compile(
    r"""(?:params|data|body|payload|query|variables)\s*:\s*"""
    r"""(?:JSON\.stringify\s*\(\s*)?\{([^{}]{0,600})\}""",
    re.S | re.I)
FIELD_RE = re.compile(r"""([A-Za-z_$][\w$]*)\s*:""")
PLACEHOLDER_RE = re.compile(r"""(?:\{(\w+)\}|:(\w+)|\$\{(\w+)\})""")
JS_REF_RE = re.compile(r"""["'`]([^"'`\s]+\.js(?:\?[^"'`\s]*)?)["'`]""", re.I)


def _clean_path(value, base_host):
    value = (value or "").strip()
    if not value or value.startswith(("mailto:", "javascript:", "data:", "#")):
        return None
    if value.startswith("//"):
        p = urlparse("https:" + value)
        if (p.hostname or "") != base_host:
            return None
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
    elif value.startswith(("http://", "https://")):
        p = urlparse(value)
        if (p.hostname or "") != base_host:
            return None
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
    elif value.startswith("/"):
        path = value.split("#")[0]
    else:
        return None
    if ".." in path or path in ("/", "/&", "/.") or path.startswith("//"):
        return None
    # A bare template such as /${id} carries no route information.
    if re.fullmatch(r"/\$\{?\w+\}?/?", path):
        return None
    if path in JUNK_EXACT or path.startswith(JUNK_PREFIX):
        return None
    if path.lower().endswith(STATIC):
        return None
    return path


def _add(out, value, base_host):
    path = _clean_path(value, base_host)
    if path:
        out.add(path)


def _harvest_text(out, text, base_host):
    for m in re.finditer(r"""(?:href|src|action)=["'`]([^"'`]+)["'`]""", text, re.I):
        _add(out, m.group(1), base_host)
    for m in re.finditer(r"""["'`](/[a-zA-Z0-9_\-./?=&{}]+)["'`]""", text):
        _add(out, m.group(1), base_host)


def _same_origin(url, base, base_host, scope=None):
    p = urlparse(url)
    if p.scheme not in ("http", "https", ""):
        return False
    if scope is not None:
        return scope.permits_url(url)
    return (p.hostname or "") == base_host


def _js_refs(text, current_url, base, base_host, scope=None):
    """Resolve .js references against the chunk itself and the site root."""
    out = set()
    for m in JS_REF_RE.finditer(text or ""):
        ref = m.group(1)
        for candidate in (urljoin(current_url, ref), urljoin(base, ref)):
            candidate = candidate.split("#")[0]
            if _same_origin(candidate, base, base_host, scope) and candidate.endswith(".js"):
                out.add(candidate)
    return out


def _html_scripts(html, base, base_host, scope=None):
    refs = set()
    for m in re.finditer(r'<(?:script|link)[^>]+(?:src|href)=["\']([^"\']+)["\']',
                         html or "", re.I):
        u = urljoin(base, m.group(1)).split("#")[0]
        if _same_origin(u, base, base_host, scope) and u.endswith(".js"):
            refs.add(u)
    return refs


def _manifest_refs(session, base, base_host, scope=None):
    refs = set()
    for path in MANIFESTS:
        try:
            r = session.get(urljoin(base, path), timeout=10, verify=False)
            data = r.json()
        except Exception:  # noqa: BLE001
            continue
        stack = [data]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
            elif isinstance(node, str) and node.endswith(".js"):
                u = urljoin(base, node).split("#")[0]
                if _same_origin(u, base, base_host, scope):
                    refs.add(u)
    return refs


def _fetch_js(session, base, base_host, seeds, scope=None):
    """Bounded BFS over same-origin JS chunks. Returns [(url, text)]."""
    seen, out, total = set(), [], 0
    queue = deque(sorted(seeds))
    while queue and len(seen) < MAX_JS_FILES and total < MAX_JS_TOTAL:
        url = queue.popleft().split("#")[0]
        if url in seen:
            continue
        seen.add(url)
        try:
            r = session.get(url, timeout=15, verify=False)
        except Exception:  # noqa: BLE001
            continue
        if r.status_code != 200 or len(r.content) > MAX_JS_BYTES:
            continue
        ctype = (r.headers.get("Content-Type") or "").lower()
        if "javascript" not in ctype and not url.endswith(".js"):
            continue
        total += len(r.content)
        out.append((url, r.text))
        for ref in _js_refs(r.text, url, base, base_host, scope):
            if ref not in seen:
                queue.append(ref)
    return out


def _near_params(text, start, end):
    fields = set()
    window = (text or "")[max(0, start - 250):min(len(text or ""), end + 400)]
    for m in PARAM_RE.finditer(window):
        for name in FIELD_RE.findall(m.group(1)):
            if name not in {"method", "headers", "url", "mode", "credentials"}:
                fields.add(name)
    return fields


def _route(method, url, text, pos, source, base_host, extra_fields=None):
    path = _clean_path(url, base_host)
    if not path:
        return None
    raw_path, _, query = path.partition("?")
    params = {k for k, _v in parse_qsl(query, keep_blank_values=True)}
    for m in PLACEHOLDER_RE.finditer(raw_path):
        params.add(next(g for g in m.groups() if g))
    params.update(_near_params(text, pos, pos + len(url)))
    params.update(extra_fields or ())
    transport = ("query" if query else
                 "path" if any(g for m in PLACEHOLDER_RE.finditer(raw_path)
                               for g in m.groups() if g) else
                 "json" if params else "unknown")
    return {"method": (method or "GET").upper(), "path": raw_path,
            "transport": transport, "params": sorted(params)[:25],
            "source": source}


def _extract_routes(text, source, base_host):
    routes = []
    if not text:
        return routes
    for m in CALL_RE.finditer(text):
        kind = (m.group("kind") or "").lower()
        method = "GET"
        if kind.startswith("axios."):
            method = kind.split(".", 1)[1].upper()
        elif kind.startswith("http."):
            method = kind.split(".", 1)[1].upper()
        elif kind.startswith("xhr."):
            method = kind.split(".", 1)[1].upper()
        else:
            rest = m.group("rest") or ""
            cut = rest.find(")")
            if cut >= 0:
                rest = rest[:cut]
            mm = re.search(r"""method\s*:\s*["'](\w+)["']""", rest, re.I)
            if mm:
                method = mm.group(1).upper()
        extra = ()
        rest = m.group("rest") or ""
        cut = rest.find(")")
        if cut >= 0:
            rest = rest[:cut]
        if kind.startswith("axios.") and method in ("POST", "PUT", "PATCH"):
            body = re.search(r"\{([^{}]{0,600})\}", rest)
            if body:
                extra = [f for f in FIELD_RE.findall(body.group(1))
                         if f not in {"method", "headers", "url"}]
        route = _route(method, m.group("url"), text, m.start(), source,
                       base_host, extra_fields=extra)
        if route:
            routes.append(route)
    for m in OPEN_RE.finditer(text):
        route = _route(m.group("method"), m.group("url"), text, m.start(),
                       source, base_host)
        if route:
            routes.append(route)
    for m in CLIENT_RE.finditer(text):
        route = _route(m.group("method"), m.group("url"), text,
                       m.start(), source, base_host)
        if route:
            routes.append(route)
    for m in FETCH_ANY_RE.finditer(text):
        rest = m.group("rest") or ""
        cut = rest.find(")")
        if cut >= 0:
            rest = rest[:cut]
        mm = re.search(r"""method\s*:\s*["'](\w+)["']""", rest, re.I)
        route = _route(mm.group(1) if mm else "GET", m.group("url"), text,
                       m.start(), source, base_host)
        if route:
            routes.append(route)
    # Template literals: `${host}/rest/products/search?q=${term}`. Backtick
    # pairing is unreliable in minified JS, so scan for path-shaped strings
    # directly and recover `${name}=` query keys near them.
    for m in re.finditer(
            r"/(?:rest|api|v\d+|graphql)/[A-Za-z0-9_./${}-]{1,120}"
            r"(?:\?[^`\"'\\\s]{0,160})?", text):
        path = m.group(0)
        query = path.split("?", 1)[1] if "?" in path else ""
        params = sorted(set(re.findall(
            r"([A-Za-z_][A-Za-z0-9_]*)=\$\{", query)))
        base_path = path.split("?", 1)[0].rstrip("./")
        if params:
            base_path += "?" + "&".join(f"{p}=" for p in params)
        route = _route("GET", base_path, text, m.start(), source, base_host)
        if route:
            routes.append(route)

    var_paths = {}
    for m in ASSIGN_RE.finditer(text):
        path = _clean_path(m.group("url"), base_host)
        if not path:
            continue
        var = m.group("var")
        var_paths[var] = path
        var_paths[var.split(".")[-1]] = path
    for m in CALL_VAR_RE.finditer(text):
        var = m.group("var")
        path = var_paths.get(var) or var_paths.get(var.split(".")[-1])
        if not path:
            continue
        route = _route(m.group("method"), path, text, m.start(),
                       source, base_host)
        if route:
            routes.append(route)
    for m in URL_KEY_RE.finditer(text):
        window = text[max(0, m.start() - 220):m.end() + 260]
        mm = re.search(r"""method\s*:\s*["'](\w+)["']""", window, re.I)
        route = _route(mm.group(1) if mm else "GET", m.group("url"),
                       text, m.start(), source, base_host)
        if route:
            routes.append(route)
    return routes


def _dedupe_routes(routes):
    best = {}
    for r in routes:
        key = (r["method"], r["path"])
        prev = best.get(key)
        if prev is None:
            best[key] = r
        else:
            prev["params"] = sorted(set(prev["params"]) | set(r["params"]))[:25]
    return sorted(best.values(), key=lambda r: (r["path"], r["method"]))


def _graphql(session, base, host, endpoints, gql):
    for path in GRAPHQL:
        for query in (INTROSPECTION, INTROSPECTION_MIN):
            try:
                r = session.post(urljoin(base, path), json={"query": query},
                                 timeout=10, verify=False)
                data = (r.json() or {}).get("data") or {}
            except Exception:  # noqa: BLE001
                continue
            schema = data.get("__schema")
            if not schema:
                continue
            gql["endpoint"] = path
            _add(endpoints, path, host)
            by_name = {t.get("name"): t for t in schema.get("types", [])}
            for kind, key in (("queryType", "queries"), ("mutationType", "mutations")):
                tname = (schema.get(kind) or {}).get("name")
                fields = by_name.get(tname, {}).get("fields") or []
                gql[key] = [f.get("name") for f in fields]
            return


def discover(base, headers=None, scope=None):
    parsed = urlparse(base)
    host = parsed.hostname or ""
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if headers:
        session.headers.update(headers)
    endpoints, routes = set(), []
    graphql_fields = {"queries": [], "mutations": [], "endpoint": None}

    try:
        r = session.get(base, timeout=15, verify=False)
        base = r.url
        host = urlparse(base).hostname or host
        html = r.text
        _harvest_text(endpoints, html, host)
        seeds = _html_scripts(html, base, host, scope) | _manifest_refs(
            session, base, host, scope)
    except Exception:  # noqa: BLE001
        html, seeds = "", set()

    # Inline scripts often hold the router table or fetch calls.
    inline = "\n".join(m.group(1) for m in
                       re.finditer(r"<script[^>]*>(.*?)</script>", html or "",
                                   re.S | re.I))
    if inline:
        _harvest_text(endpoints, inline, host)
        routes.extend(_extract_routes(inline, "inline", host))

    for js_url, js_text in _fetch_js(session, base, host, seeds, scope):
        _harvest_text(endpoints, js_text, host)
        routes.extend(_extract_routes(js_text, "js", host))

    for path in OPENAPI:
        try:
            r = session.get(urljoin(base, path), timeout=10, verify=False)
        except Exception:  # noqa: BLE001
            continue
        if r.status_code != 200:
            continue
        try:
            spec = r.json()
        except Exception:  # noqa: BLE001
            continue
        for p, ops in (spec.get("paths") or {}).items():
            _add(endpoints, p, host)
            if isinstance(ops, dict):
                for verb in ops:
                    if str(verb).lower() in VERBS:
                        routes.append({"method": str(verb).upper(), "path": p,
                                       "transport": "unknown", "params": [],
                                       "source": "openapi"})

    for path in ("/sitemap.xml", "/robots.txt"):
        try:
            r = session.get(urljoin(base, path), timeout=10, verify=False)
        except Exception:  # noqa: BLE001
            continue
        if path.endswith(".xml"):
            for m in re.finditer(r'<loc>([^<]+)</loc>', r.text or "", re.I):
                _add(endpoints, m.group(1), host)
        else:
            for m in re.finditer(r'(/[a-zA-Z0-9_\-./]+)', r.text or ""):
                _add(endpoints, m.group(1), host)

    _graphql(session, base, host, endpoints, graphql_fields)

    routes = _dedupe_routes(routes)
    for r in routes:
        _add(endpoints, r["path"], host)
    return sorted(endpoints), graphql_fields, routes


def main():
    ap = argparse.ArgumentParser(description="Harvest endpoints and emit seed configs")
    ap.add_argument("-t", "--target", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--identities", help="identities.json; owner session used for discovery")
    ap.add_argument("--runtime", action="store_true",
                    help="also load the SPA in headless Chrome and capture XHR/fetch")
    ap.add_argument("--runtime-storage",
                    help="Playwright storage_state.json for an authenticated session")
    ap.add_argument("--runtime-pages",
                    help="comma-separated SPA routes to visit after the entry page")
    ap.add_argument("--har", help="HAR file to import into the store and routes")
    ap.add_argument("--store", help="SQLite transaction store "
                                    "(default: <output>/transactions.db)")
    ap.add_argument("--scope", help="scope YAML/JSON; enforced for HTTP and browser passes")
    ap.add_argument("--max-rps", type=float, default=0,
                    help="global rate cap for the static pass (0 = scope/default)")
    args = ap.parse_args()

    base = args.target if args.target.startswith(("http://", "https://")) else f"https://{args.target}"
    headers = {}
    owner = None
    if args.identities:
        idents = identity.identities(args.identities)
        owner = idents.get("owner")
        headers = identity.headers(owner)

    sc = None
    if args.scope:
        import scope as scope_mod
        sc = scope_mod.Scope.load(args.scope)
        if not sc.permits_url(base):
            print(f"[SCOPE] refusing out-of-scope target: {base}")
            return 2
        rps = args.max_rps or sc.max_rps or 0
        scope_mod.install_guard(sc, scope_mod.RateLimiter(rps) if rps else None)
        print(f"[SCOPE] {sc.summary()}")

    os.makedirs(args.output, exist_ok=True)
    store = None
    if args.store or args.har or args.runtime:
        import transactions
        store_path = args.store or os.path.join(args.output, "transactions.db")
        store = transactions.Store(store_path)
        print(f"[STORE] {store_path}")

    endpoints, gql, routes = discover(base, headers=headers, scope=sc)
    if store is not None:
        store.add_routes(routes)

    runtime_routes = []
    if args.runtime:
        import runtime_harvest
        pages = [p.strip() for p in (args.runtime_pages or "").split(",") if p.strip()]
        runtime_routes = runtime_harvest.harvest(
            base, scope=sc, storage_state=args.runtime_storage,
            cookies=(owner or {}).get("cookies"), headers=headers, paths=pages,
            store=store, identity="owner" if owner else None)
        routes = _dedupe_routes(routes + runtime_routes)
        print(f"[runtime] {len(runtime_routes)} routes captured")

    if args.har:
        import har_ingest
        har_eps, har_routes = har_ingest.ingest(
            args.har, store=store, scope=sc, target=base)
        endpoints = sorted(set(endpoints) | set(har_eps))
        routes = _dedupe_routes(routes + har_routes)
        print(f"[har] {len(har_eps)} endpoints, {len(har_routes)} routes")

    if store is not None:
        graph = store.derive_routes()
        counts = store.summary()
        print(f"[STORE] {counts['transactions']} transactions, "
              f"{counts['routes']} routes, "
              f"{len([r for r in graph if r['object_hint']])} object routes")
        store.close()
    with open(os.path.join(args.output, "endpoints.txt"), "w") as fh:
        fh.write("\n".join(endpoints) + ("\n" if endpoints else ""))
    with open(os.path.join(args.output, "routes.json"), "w") as fh:
        json.dump({"target": base, "routes": routes}, fh, indent=2)
    if args.runtime:
        with open(os.path.join(args.output, "runtime_routes.json"), "w") as fh:
            json.dump({"target": base, "routes": runtime_routes}, fh, indent=2)

    requests_seed = [{"method": "GET", "path": p, "expect": "authenticated"}
                     for p in endpoints if "?" not in p][:200]
    if gql.get("endpoint"):
        requests_seed.append({"method": "POST", "path": gql["endpoint"],
                              "body": {"query": "{__typename}"},
                              "expect": "authenticated"})
    with open(os.path.join(args.output, "authz.json"), "w") as fh:
        json.dump({"allow_state_change": False, "requests": requests_seed},
                  fh, indent=2)

    if gql.get("endpoint"):
        with open(os.path.join(args.output, "graphql_fields.json"), "w") as fh:
            json.dump(gql, fh, indent=2)

    summary = {"target": base, "endpoints": len(endpoints),
               "routes": len(routes), "runtime_routes": len(runtime_routes),
               "graphql": gql.get("endpoint"),
               "authz_requests": len(requests_seed)}
    with open(os.path.join(args.output, "discovery.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    print(f"[ok] {len(endpoints)} endpoints, {len(routes)} routes, "
          f"authz seeds {len(requests_seed)}, graphql={gql.get('endpoint')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
