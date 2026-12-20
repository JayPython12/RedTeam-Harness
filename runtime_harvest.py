#!/usr/bin/env python3
"""runtime_harvest.py - capture API calls a SPA makes after it boots.

Static bundle parsing misses URLs that are assembled at runtime or fetched only
after a route renders. This pass loads the page in headless Chrome, records
XHR/fetch/WebSocket requests, and turns them into the same route objects as
discover_http.py.

Scope discipline: every browser request passes through a route handler. A URL
outside the engagement scope (or off the target host when no scope is given)
is aborted before it leaves the browser, so third-party CDNs/analytics are
never contacted. An explicit open/unscoped Scope permits all non-excluded
hosts; when no scope object is supplied the default stays target-host only.

Optional; requires Playwright and Chrome. Set HARNESS_NO_BROWSER=1 to skip.
"""
import json
import os
import re
from pathlib import Path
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


def _decode_cookie_value(value):
    """Support api-recon style b64json:/json: cookie values."""
    text = str(value)
    if text.startswith("b64json:"):
        import base64
        raw = base64.b64encode(text[8:].encode()).decode()
        return raw
    if text.startswith("json:"):
        return text[5:]
    return text


def _config_cookies(host, entries):
    out = []
    for entry in entries or []:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        value = _decode_cookie_value(entry.get("value", ""))
        cookie = {"name": str(entry["name"]), "value": value}
        if entry.get("url"):
            cookie["url"] = str(entry["url"])
        else:
            cookie["domain"] = str(entry.get("domain") or host)
            cookie["path"] = str(entry.get("path") or "/")
        out.append(cookie)
    return out


def load_runtime_config(config):
    """Normalise an api-recon style runtime mock/stub config.

    Accepts a dict or path to JSON. Supported keys include cookies,
    localStorage, stubs, neutralize, forward, apiPattern, loginUrlPattern and
    routes. Unknown keys are ignored so the same config can carry extra notes.
    """
    if not config:
        return {}
    if isinstance(config, (str, os.PathLike)):
        try:
            data = json.loads(Path(config).read_text())
        except Exception as exc:  # noqa: BLE001
            print(f"[runtime] cannot read config {config}: {exc}", flush=True)
            return {}
    elif isinstance(config, dict):
        data = dict(config)
    else:
        return {}
    cfg = dict(data)
    stubs = []
    for entry in cfg.get("stubs") or []:
        if not isinstance(entry, dict) or not entry.get("match"):
            continue
        try:
            rx = re.compile(str(entry["match"]))
        except re.error as exc:
            print(f"[runtime] invalid stub regex {entry.get('match')!r}: {exc}",
                  flush=True)
            continue
        stubs.append({"re": rx, "body": entry.get("body", {})})
    cfg["_stubs"] = stubs
    pattern = cfg.get("apiPattern") or cfg.get("api_pattern")
    if isinstance(pattern, str):
        try:
            cfg["_api_re"] = re.compile(pattern)
        except re.error:
            cfg["_api_re"] = re.compile(
                r"/(?:api|rest|service|gateway|graphql|v\d)(?:/|\b)", re.I)
    elif hasattr(pattern, "search"):
        cfg["_api_re"] = pattern
    else:
        cfg["_api_re"] = re.compile(
            r"/(?:api|rest|service|gateway|graphql|v\d)(?:/|\b)", re.I)
    login = cfg.get("loginUrlPattern") or cfg.get("login_url_pattern")
    if isinstance(login, str) and login:
        try:
            cfg["_login_re"] = re.compile(login)
        except re.error:
            cfg["_login_re"] = None
    elif hasattr(login, "search"):
        cfg["_login_re"] = login
    else:
        cfg["_login_re"] = None
    neutralize = cfg.get("neutralize")
    if isinstance(neutralize, dict):
        cfg["_neutralize"] = {
            "fields": list(neutralize.get("fields") or []),
            "success": neutralize.get("success", 0),
            "flags": dict(neutralize.get("flags") or {}),
        }
    else:
        cfg["_neutralize"] = None
    return cfg


def _neutralize_json(text, neutralize):
    if not neutralize or not text:
        return text
    try:
        data = json.loads(text)
    except Exception:  # noqa: BLE001
        return text
    if not isinstance(data, dict):
        return text
    changed = False
    for field in neutralize.get("fields") or []:
        if field in data and data[field] != neutralize.get("success"):
            data[field] = neutralize.get("success")
            changed = True
    for key, value in (neutralize.get("flags") or {}).items():
        if data.get(key) != value:
            data[key] = value
            changed = True
    if "data" in data and data["data"] is None:
        data["data"] = {}
        changed = True
    return json.dumps(data) if changed else text


def harvest(base, scope=None, storage_state=None, cookies=None, headers=None,
            paths=None, timeout_ms=20000, settle_ms=2500, store=None,
            identity=None, config=None, record_responses=False):
    """Load base (and optional paths) in Chrome; return runtime routes.

    ``config`` enables credential-free api-recon style stubbing: fake auth
    cookies/localStorage, explicit JSON stubs for bootstrap/permission
    endpoints, and optional neutralisation of fake unauthorised response codes.
    Every browser request still passes through the scope/host guard first.
    """
    if os.environ.get("HARNESS_NO_BROWSER"):
        print("[SKIP] runtime: HARNESS_NO_BROWSER is set", flush=True)
        return []
    try:
        from playwright.sync_api import sync_playwright
    except Exception:  # noqa: BLE001
        print("[SKIP] runtime: playwright is not installed", flush=True)
        return []

    cfg = load_runtime_config(config)
    parsed = urlparse(base)
    host = parsed.hostname or ""
    chrome = os.environ.get("CHROME_PATH", DEFAULT_CHROME)
    records = []
    details = []
    api_seen = [0]

    def allowed(url):
        if url.startswith(("data:", "blob:", "about:", "chrome:")):
            return True
        try:
            import scope as scope_mod
            if scope_mod.current_scope() is not None:
                return scope_mod.check_url(url)
        except Exception:  # noqa: BLE001
            pass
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
            state = storage_state or cfg.get("storage_state")
            if state:
                kwargs["storage_state"] = state
            if headers:
                kwargs["extra_http_headers"] = dict(headers)
            context = browser.new_context(**kwargs)
            local_storage = cfg.get("localStorage") or cfg.get("local_storage")
            if isinstance(local_storage, dict) and local_storage:
                payload = json.dumps(local_storage)
                context.add_init_script(
                    "(() => { const kv = %s; try { for (const k in kv) "
                    "localStorage.setItem(k, typeof kv[k] === 'string' ? "
                    "kv[k] : JSON.stringify(kv[k])); } catch (e) {} })();"
                    % payload)
            ck = _cookies_for(host, cookies)
            ck += _config_cookies(host, cfg.get("cookies"))
            if ck:
                context.add_cookies(ck)
            page = context.new_page()

            api_re = cfg.get("_api_re")
            login_re = cfg.get("_login_re")
            neutralize = cfg.get("_neutralize")

            def guard(route):
                url = route.request.url
                if not allowed(url):
                    route.abort()
                    return
                if api_re and api_re.search(url):
                    api_seen[0] += 1
                if (login_re and route.request.is_navigation_request()
                        and api_seen[0] > 0 and login_re.search(url)):
                    route.fulfill(status=204, body="")
                    return
                for stub in cfg.get("_stubs") or []:
                    if stub["re"].search(url):
                        route.fulfill(status=200,
                                      content_type="application/json",
                                      body=json.dumps(stub["body"]))
                        return
                if api_re and api_re.search(url) and cfg.get("forward") is False:
                    fallback = cfg.get("fallback_body") or {
                        "data": {}, "list": [], "total": 0, "success": True}
                    route.fulfill(status=200,
                                  content_type="application/json",
                                  body=json.dumps(fallback))
                    return
                if (neutralize and api_re and api_re.search(url)
                        and route.request.resource_type in ("xhr", "fetch")):
                    try:
                        resp = route.fetch()
                        body = resp.body()
                        text = body.decode("utf-8", "replace")
                        patched = _neutralize_json(text, neutralize)
                        if patched != text:
                            route.fulfill(status=resp.status,
                                          headers=resp.headers,
                                          body=patched.encode())
                        else:
                            route.fulfill(response=resp)
                    except Exception:  # noqa: BLE001
                        route.continue_()
                    return
                route.continue_()

            page.route("**/*", guard)
            page.on("request", lambda req: records.append(
                (req.method, req.url, req.post_data, req.resource_type)))
            page.on("websocket", lambda ws: records.append(
                ("GET", ws.url, None, "websocket")))
            if record_responses:
                def capture(req):
                    try:
                        if api_re and api_re.search(req.url):
                            details.append({
                                "method": req.method, "url": req.url,
                                "resource_type": req.resource_type})
                    except Exception:  # noqa: BLE001
                        pass
                page.on("request", capture)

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
            extra_routes = cfg.get("routes") or []
            for pth in list(paths or []) + list(extra_routes or []):
                if not pth:
                    continue
                urls.append(pth if str(pth).startswith(("http://", "https://"))
                            else base.rstrip("/") + "/" + str(pth).lstrip("/"))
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
            if record_responses:
                cfg["_details"] = details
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
