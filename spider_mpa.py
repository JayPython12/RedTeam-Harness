#!/usr/bin/env python3
"""spider_mpa.py - bounded same-origin crawler for server-rendered apps.

Adapted from the api-recon MPA fallback idea: when there is no JS endpoint
bundle, harvest API surface from HTML forms, links and inline ajax calls.
Only GET pages are fetched; destructive-looking links are skipped by default.

Usage:
  python3 spider_mpa.py -t https://app.example -o recon/ --scope scope.yaml
  python3 spider_mpa.py -t https://app.example -o recon/ --unscoped \
      --cookie-env SESSION_COOKIE --max 200 --depth 4

Outputs:
  forms.txt       METHOD /action  [field1, field2, ...]
  links.txt       same-origin paths reached
  api_inline.txt  url-like strings in inline scripts / event handlers
  spider.json     summary + limitations
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests

SKIP_EXT = re.compile(
    r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|pdf|zip|mp4|webp|js)(?:\?|$)",
    re.I)
API_HINT = re.compile(
    r"/(?:api|rest|service|ajax|action|do|rpc|graphql|v\d|admin|backend)\b",
    re.I)
DESTRUCTIVE = re.compile(
    r"logout|signout|log-out|delete|remove|destroy|drop|export|download|"
    r"revoke|deactivate|disable", re.I)


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.scripts, self.inline = [], [], []
        self.forms, self._cur = [], None
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.scripts.append(a["src"])
        elif tag == "form":
            self._cur = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "GET").upper(),
                "params": [],
            }
        elif tag in ("input", "select", "textarea", "button") and \
                self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["params"].append(name)
        for value in a.values():
            for match in re.findall(r"""["'](/[^"']{2,120})["']""",
                                    value or ""):
                if API_HINT.search(match):
                    self.inline.append(match)

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None

    def handle_data(self, data):
        if self._in_script and data:
            for match in re.findall(
                    r"""["'`](/[A-Za-z0-9_\-./{}$:?=&]{2,160})["'`]""", data):
                if API_HINT.search(match):
                    self.inline.append(match)


def _same_origin(url, origin):
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}" == origin


def _clean_link(link):
    link = (link or "").strip()
    if not link or link.startswith(("mailto:", "tel:", "javascript:", "#")):
        return None
    return link.split("#", 1)[0]


def crawl(base, scope=None, headers=None, max_pages=200, max_depth=4,
          include=None, exclude=None, session=None, log=print):
    base = base if base.startswith(("http://", "https://")) else "https://" + base
    parsed = urlparse(base)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    if scope is not None and not scope.permits_url(base):
        raise ValueError(f"target is out of scope: {base}")
    inc = re.compile(include, re.I) if include else None
    exc = re.compile(exclude, re.I) if exclude else None
    session = session or requests.Session()
    session.headers.setdefault("User-Agent", "Mozilla/5.0 (Pentest; RedTeam/1.0)")
    if headers:
        session.headers.update(headers)

    seen, forms, inline, links = set(), {}, set(), set()
    queue = deque([(base, 0)])
    seen.add(base)
    fetched = 0
    errors = []
    while queue and fetched < max_pages:
        url, depth = queue.popleft()
        if scope is not None and not scope.permits_url(url):
            continue
        try:
            resp = session.get(url, timeout=20, verify=False,
                               allow_redirects=True)
        except Exception as exc_one:  # noqa: BLE001
            errors.append(f"{url}: {type(exc_one).__name__}")
            continue
        fetched += 1
        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "html" not in ctype and "xml" not in ctype:
            continue
        try:
            page = Page()
            page.feed(resp.text or "")
        except Exception as exc_one:  # noqa: BLE001
            errors.append(f"{url}: parse {type(exc_one).__name__}")
            continue
        links.add(url[len(origin):] or "/")
        for form in page.forms:
            action = urljoin(url, form["action"] or url)
            if not _same_origin(action, origin):
                continue
            if scope is not None and not scope.permits_url(action):
                continue
            key = f"{form['method']} {action[len(origin):] or '/'}"
            forms.setdefault(key, set()).update(form["params"])
        for item in page.inline:
            inline.add(item)
        if depth >= max_depth:
            continue
        for href in page.links:
            link = _clean_link(href)
            if not link:
                continue
            nxt = urljoin(url, link)
            if not _same_origin(nxt, origin):
                continue
            if scope is not None and not scope.permits_url(nxt):
                continue
            if SKIP_EXT.search(nxt):
                continue
            if DESTRUCTIVE.search(nxt):
                continue
            if exc and exc.search(nxt):
                continue
            if inc and not inc.search(nxt):
                continue
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, depth + 1))
    log(f"[spider] fetched {fetched} page(s), max {max_pages}, depth {max_depth}")
    return {
        "base": base,
        "origin": origin,
        "pages_fetched": fetched,
        "forms": {k: sorted(v) for k, v in sorted(forms.items())},
        "links": sorted(links),
        "api_inline": sorted(inline),
        "errors": errors[:100],
        "limitations": "GET-only crawl; destructive-looking links skipped",
    }


def write_outputs(result, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "forms.txt"), "w") as fh:
        for key, params in result["forms"].items():
            fh.write(f"{key}  [{', '.join(params)}]\n")
    with open(os.path.join(outdir, "links.txt"), "w") as fh:
        fh.write("\n".join(result["links"]) +
                 ("\n" if result["links"] else ""))
    with open(os.path.join(outdir, "api_inline.txt"), "w") as fh:
        fh.write("\n".join(result["api_inline"]) +
                 ("\n" if result["api_inline"] else ""))
    with open(os.path.join(outdir, "spider.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description="Bounded MPA API-surface spider")
    ap.add_argument("-t", "--target", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--scope", help="scope YAML/JSON file")
    ap.add_argument("--unscoped", "--no-scope", dest="unscoped",
                    action="store_true",
                    help="explicit open assessment (no in_scope host allowlist)")
    ap.add_argument("--max-rps", type=float, default=0)
    ap.add_argument("--cookie", default="")
    ap.add_argument("--cookie-env", default="",
                    help="read the Cookie header value from this env var")
    ap.add_argument("--max", type=int, default=200)
    ap.add_argument("--depth", type=int, default=4)
    ap.add_argument("--include", default="",
                    help="only follow links matching this regex")
    ap.add_argument("--exclude", default="",
                    help="extra link exclude regex (destructive defaults stay on)")
    args = ap.parse_args(argv)

    sc = None
    if args.scope or args.unscoped:
        import scope as scope_mod
        try:
            sc = scope_mod.resolve_scope(args.scope, args.unscoped,
                                         engagement="spider-mpa")
        except Exception as exc:  # noqa: BLE001
            print(f"[SCOPE] {exc}", file=sys.stderr)
            return 2
        rps = args.max_rps or sc.max_rps or 0
        scope_mod.install_guard(
            sc, scope_mod.RateLimiter(rps) if rps else None)
        print(f"[SCOPE] {sc.summary()}", file=sys.stderr)
        if sc.unscoped:
            print("[SCOPE] open mode: no in_scope host allowlist",
                  file=sys.stderr)
    headers = {}
    cookie = args.cookie
    if args.cookie_env:
        cookie = os.environ.get(args.cookie_env, "")
        if not cookie:
            print(f"[!] env var {args.cookie_env} is empty", file=sys.stderr)
            return 2
    if cookie:
        headers["Cookie"] = cookie
    try:
        result = crawl(args.target, scope=sc, headers=headers,
                       max_pages=args.max, max_depth=args.depth,
                       include=args.include or None,
                       exclude=args.exclude or None)
    except ValueError as exc:
        print(f"[SCOPE] {exc}", file=sys.stderr)
        return 2
    write_outputs(result, args.output)
    print(f"[+] forms (endpoints): {len(result['forms'])}  -> forms.txt")
    print(f"[+] inline ajax urls:  {len(result['api_inline'])} -> api_inline.txt")
    print(f"[+] pages reached:     {len(result['links'])} -> links.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
