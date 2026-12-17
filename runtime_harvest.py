#!/usr/bin/env python3
"""runtime_harvest.py - capture API calls a SPA makes after it boots.

Static bundle parsing misses URLs that are assembled at runtime or fetched only
after a route renders. This pass loads the page in headless Chrome, records
XHR/fetch/WebSocket requests, and turns them into the same route objects as
discover_http.py.

Scope discipline: every browser request passes through a route handler. A URL
outside the engagement scope (or off the target host when no scope is given)
is aborted before it leaves the browser, so third-party CDNs/analytics are
never contacted.

Optional; requires Playwright and Chrome. Set HARNESS_NO_BROWSER=1 to skip.
"""
import json
import os
import re
from urllib.parse import parse_qsl, urlparse

STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
          ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4")
JUNK_PREFIX = ("/_next/", "/_error", "/_app", "/404", "/SENTRY")
JUNK_EXACT = {"/_next", "/_head", "/_index", "/_not-found", "/_tree",
              "/_app", "/_error", "/_document", "/_b"}
PLACEHOLDER_RE = re.compile(r"(?:\{(\w+)\}|:(\w+)|\$\{(\w+)\})")
DEFAULT_CHROME = "/usr/bin/google-chrome"


def _clean_path(url, base_host):
    p = urlparse(url)
    if (p.hostname or "") != base_host:
        return None
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    if ".." in path or path in ("/", "/&", "/.") or path.startswith("//"):
        return None
    if path in JUNK_EXACT or path.startswith(JUNK_PREFIX):
        return None
    if path.lower().endswith(STATIC):
        return None
    low = path.lower()
    if low.endswith(".json") and any(seg in low for seg in
                                     ("/assets/", "/static/", "/locales/",
                                      "/i18n/", "/translations/")):
        return None
    if re.fullmatch(r"/\$\{?\w+\}?/?", path):
        return None
    return path


def _body_fields(post_data):
    if not post_data:
        return set(), None
    try:
        data = json.loads(post_data)
        if isinstance(data, dict):
            return set(data.keys()), "json"
    except Exception:  # noqa: BLE001
        pass
    if "=" in post_data:
        return {k for k, _v in parse_qsl(post_data, keep_blank_values=True)}, "form"
    return set(), None


def route_from_request(base_host, method, url, post_data=None,
                       resource_type=None):
    """Pure conversion used by the browser pass and by tests."""
    if resource_type not in ("xhr", "fetch", "websocket", "document"):
        return None
    host = (urlparse(url).hostname or "")
    if host != base_host:
        # Same-site API hosts (api.example.com for app.example.com) are
        # legitimate runtime surfaces. Keep the absolute URL so modules can
        # replay it; the scope guard still decides whether it is allowed.
        if not host.endswith("." + base_host):
            return None
        path = url
        if path.startswith(("http://", "https://")):
            path = path.split("#")[0]
    else:
        path = _clean_path(url, base_host)
        if not path:
            return None
    raw_path, _, query = path.partition("?")
    params = {k for k, _v in parse_qsl(query, keep_blank_values=True)}
    for m in PLACEHOLDER_RE.finditer(raw_path):
        params.add(next(g for g in m.groups() if g))
    body_fields, body_kind = _body_fields(post_data)
    params.update(body_fields)
    if resource_type == "websocket":
        transport = "websocket"
    elif body_kind:
        transport = body_kind
    elif query:
        transport = "query"
    elif params:
        transport = "path"
    else:
        transport = "unknown"
    return {"method": (method or "GET").upper(), "path": raw_path,
            "transport": transport, "params": sorted(params)[:25],
            "source": "runtime"}


def _dedupe(routes):
    best = {}
    for r in routes:
        key = (r["method"], r["path"])
        prev = best.get(key)
        if prev is None:
            best[key] = r
        else:
            prev["params"] = sorted(set(prev["params"]) | set(r["params"]))[:25]
    return sorted(best.values(), key=lambda r: (r["path"], r["method"]))


def _cookies_for(host, cookies):
    out = []
    if isinstance(cookies, str):
        for pair in cookies.split(";"):
            if "=" in pair:
                k, v = pair.strip().split("=", 1)
                out.append({"name": k, "value": v, "domain": host, "path": "/"})
    elif isinstance(cookies, dict):
        for k, v in cookies.items():
            out.append({"name": str(k), "value": str(v), "domain": host,
                        "path": "/"})
    return out


def harvest(base, scope=None, storage_state=None, cookies=None, headers=None,
            paths=None, timeout_ms=20000, settle_ms=2500, store=None,
            identity=None):
    """Load base (and optional paths) in Chrome; return runtime routes."""
    if os.environ.get("HARNESS_NO_BROWSER"):
        print("[SKIP] runtime: HARNESS_NO_BROWSER is set", flush=True)
        return []
    try:
        from playwright.sync_api import sync_playwright
    except Exception:  # noqa: BLE001
        print("[SKIP] runtime: playwright is not installed", flush=True)
        return []

    parsed = urlparse(base)
    host = parsed.hostname or ""
    chrome = os.environ.get("CHROME_PATH", DEFAULT_CHROME)
    records = []

    def allowed(url):
        if url.startswith(("data:", "blob:", "about:", "chrome:")):
            return True
        if scope is not None:
            return scope.permits_url(url)
        return (urlparse(url).hostname or "") == host

    try:
        with sync_playwright() as p:
            launch = {"headless": True, "args": ["--no-sandbox"]}
            if os.path.exists(chrome):
                launch["executable_path"] = chrome
            browser = p.chromium.launch(**launch)
            kwargs = {}
            if storage_state:
                kwargs["storage_state"] = storage_state
            if headers:
                kwargs["extra_http_headers"] = dict(headers)
            context = browser.new_context(**kwargs)
            ck = _cookies_for(host, cookies)
            if ck:
                context.add_cookies(ck)
            page = context.new_page()

            def guard(route):
                if allowed(route.request.url):
                    route.continue_()
                else:
                    route.abort()

            page.route("**/*", guard)
            page.on("request", lambda req: records.append(
                (req.method, req.url, req.post_data, req.resource_type)))

            if store is not None:
                def on_response(resp):
                    try:
                        req = resp.request
                        if not allowed(req.url):
                            return
                        body = None
                        try:
                            body = resp.text()
                        except Exception:  # noqa: BLE001
                            pass
                        store.record(
                            method=req.method, url=req.url,
                            status=resp.status,
                            request_headers=req.headers,
                            request_body=req.post_data,
                            response_headers=resp.headers,
                            response_body=body, source="runtime",
                            identity=identity,
                            resource_type=req.resource_type)
                    except Exception:  # noqa: BLE001
                        pass
                page.on("response", on_response)

            urls = [base]
            for pth in (paths or []):
                urls.append(pth if pth.startswith(("http://", "https://"))
                            else base.rstrip("/") + "/" + pth.lstrip("/"))
            for url in urls:
                if not allowed(url):
                    continue
                try:
                    page.goto(url, wait_until="domcontentloaded",
                              timeout=timeout_ms)
                    page.wait_for_timeout(settle_ms)
                    page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                    page.wait_for_timeout(500)
                except Exception:  # noqa: BLE001
                    continue
            browser.close()
    except Exception as e:  # noqa: BLE001
        print(f"[SKIP] runtime: browser failed ({type(e).__name__}: {e})",
              flush=True)
        return []

    routes = [route_from_request(host, m, u, d, rt) for m, u, d, rt in records]
    return _dedupe([r for r in routes if r])


if __name__ == "__main__":
    import sys
    base = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
    print(json.dumps(harvest(base), indent=2))
