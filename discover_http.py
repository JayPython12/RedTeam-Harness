#!/usr/bin/env python3
"""discover_http.py - harvest endpoints and emit harness seed configs.

Sources: page HTML (links, scripts, forms), JS bundles, OpenAPI/Swagger, GraphQL
introspection, sitemap, robots.

Outputs (in -o DIR):
  endpoints.txt       one path per line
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
from urllib.parse import urljoin, urlparse

import requests

import identity

STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
          ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4")
OPENAPI = ["/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs",
           "/v1/api-docs", "/openapi.yaml", "/swagger.yaml"]
GRAPHQL = ["/graphql", "/api/graphql", "/gql", "/v1/graphql"]
INTROSPECTION = ("{__schema{queryType{name} mutationType{name} "
                 "types{name kind fields{name}}}}")


JUNK_PREFIX = ("/_next/", "/_error", "/_app", "/404", "/SENTRY")
JUNK_EXACT = {"/_next", "/_head", "/_index", "/_not-found", "/_tree",
              "/_app", "/_error", "/_document", "/_b"}


def _add(out, value, base_host):
    value = (value or "").strip()
    if not value or value.startswith(("mailto:", "javascript:", "data:", "#")):
        return
    if value.startswith("//"):
        p = urlparse("https:" + value)
        if (p.hostname or "") != base_host:
            return
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
    elif value.startswith(("http://", "https://")):
        p = urlparse(value)
        if (p.hostname or "") != base_host:
            return
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
    elif value.startswith("/"):
        path = value.split("#")[0]
    else:
        return
    if ".." in path or path in ("/", "/&", "/.") or path.startswith("//"):
        return
    if path in JUNK_EXACT or path.startswith(JUNK_PREFIX):
        return
    if path.lower().endswith(STATIC):
        return
    out.add(path)


def _harvest_text(out, text, base_host):
    for m in re.finditer(r"""(?:href|src|action)=["'`]([^"'`]+)["'`]""", text, re.I):
        _add(out, m.group(1), base_host)
    for m in re.finditer(r"""["'`](/[a-zA-Z0-9_\-./?=&{}]+)["'`]""", text):
        _add(out, m.group(1), base_host)


def discover(base, headers=None):
    parsed = urlparse(base)
    host = parsed.hostname or ""
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if headers:
        session.headers.update(headers)
    endpoints = set()
    graphql_fields = {"queries": [], "mutations": [], "endpoint": None}

    try:
        r = session.get(base, timeout=15, verify=False)
        base = r.url
        host = urlparse(base).hostname or host
        _harvest_text(endpoints, r.text, host)
        scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', r.text, re.I)
    except Exception:  # noqa: BLE001
        scripts = []

    for src in scripts[:12]:
        try:
            js = session.get(urljoin(base, src), timeout=15, verify=False).text
        except Exception:  # noqa: BLE001
            continue
        _harvest_text(endpoints, js, host)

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
        for p in (spec.get("paths") or {}):
            _add(endpoints, p, host)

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

    for path in GRAPHQL:
        try:
            r = session.post(urljoin(base, path), json={"query": INTROSPECTION},
                             timeout=10, verify=False)
            data = (r.json() or {}).get("data") or {}
        except Exception:  # noqa: BLE001
            continue
        schema = data.get("__schema")
        if not schema:
            continue
        graphql_fields["endpoint"] = path
        _add(endpoints, path, host)
        by_name = {t.get("name"): t for t in schema.get("types", [])}
        for kind, key in (("queryType", "queries"), ("mutationType", "mutations")):
            tname = (schema.get(kind) or {}).get("name")
            fields = by_name.get(tname, {}).get("fields") or []
            graphql_fields[key] = [f.get("name") for f in fields]
        break

    return sorted(endpoints), graphql_fields


def main():
    ap = argparse.ArgumentParser(description="Harvest endpoints and emit seed configs")
    ap.add_argument("-t", "--target", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--identities", help="identities.json; owner session used for discovery")
    args = ap.parse_args()

    base = args.target if args.target.startswith(("http://", "https://")) else f"https://{args.target}"
    headers = {}
    if args.identities:
        idents = identity.identities(args.identities)
        headers = identity.headers(idents.get("owner"))
    endpoints, gql = discover(base, headers=headers)

    os.makedirs(args.output, exist_ok=True)
    with open(os.path.join(args.output, "endpoints.txt"), "w") as fh:
        fh.write("\n".join(endpoints) + ("\n" if endpoints else ""))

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
               "graphql": gql.get("endpoint"),
               "authz_requests": len(requests_seed)}
    with open(os.path.join(args.output, "discovery.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    print(f"[ok] {len(endpoints)} endpoints, authz seeds {len(requests_seed)}, "
          f"graphql={gql.get('endpoint')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
