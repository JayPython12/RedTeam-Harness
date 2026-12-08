#!/usr/bin/env python3
"""dom_xss.py - runtime DOM XSS checks with headless Chrome.

Targets client-side sinks that server-side reflection checks cannot see:
location.search, location.hash, postMessage-ish routing, and innerHTML writes.

Config (--dom-xss dom.json):

{
  "confirm": true,
  "allow_payload": true,
  "browser": true,
  "max_payloads": 10,
  "endpoints": [
    {"path": "/", "param": "q", "hash": false},
    {"path": "/", "hash": true}
  ]
}
"""
import json
import os
from typing import List
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

import scope as scope_mod

requests.packages.urllib3.disable_warnings()
FINDINGS = []
_SEEN = set()

PAYLOADS = [
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    '"><svg onload=alert(1)>',
    '<details open ontoggle=alert(1)>',
    'javascript:alert(1)',
    '<input autofocus onfocus=alert(1)>',
    '<video><source onerror=alert(1)>',
    '<svg><animate onbegin=alert(1) attributeName=x dur=1s>',
    '<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>',
    '<noscript><p title="</noscript><img src=x onerror=alert(1)>">',
    '<iframe srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;">',
    'java\tscript:alert(1)',
    'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==',
]


def finding(severity, title, url, detail="", evidence="", confidence="candidate"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "dom_xss", "severity": severity, "title": title, "url": url,
         "detail": detail, "evidence": (evidence or "")[:400],
         "confidence": confidence}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _with_param(url, name, value):
    # SPA hash routes keep their query inside the fragment
    # (e.g. /#/search?q=). Parameterise that query instead of adding a
    # server-side query string before the fragment.
    if "#" in url:
        base, frag = url.split("#", 1)
        path, _, frag_query = frag.partition("?")
        params = dict(parse_qsl(frag_query, keep_blank_values=True))
        params[name] = value
        return base + "#" + path + "?" + urlencode(params)
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query[name] = value
    return urlunparse(parsed._replace(query=urlencode(query)))


def _url_for(base, endpoint, payload):
    path = str(endpoint.get("path") or "/")
    url = path if path.startswith(("http://", "https://")) else urljoin(base, path)
    if endpoint.get("hash"):
        return url.split("#", 1)[0] + "#" + payload
    return _with_param(url, str(endpoint.get("param") or "q"), payload)


def _chrome_launch():
    headed = os.environ.get("HARNESS_BROWSER_HEADED") == "1"
    launch = {"headless": not headed,
              "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
    if headed:
        launch["args"] += ["--window-position=-2400,0", "--window-size=1200,800"]
    chrome = os.environ.get("CHROME_PATH") or "/usr/bin/google-chrome"
    if os.path.exists(chrome):
        launch["executable_path"] = chrome
    return launch


def _browser():
    if os.environ.get("HARNESS_NO_BROWSER") == "1":
        return None
    try:
        from playwright.sync_api import sync_playwright
        return sync_playwright().start()
    except Exception:  # noqa: BLE001
        return None


def run(targets: List[str], dom_xss: str = None, auth_token: str = None):
    if not dom_xss:
        print("[SKIP] dom_xss: no --dom-xss config", flush=True)
        return []
    try:
        cfg = json.load(open(dom_xss))
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] dom_xss: cannot read config: {exc}", flush=True)
        return []
    if cfg.get("confirm") is not True or cfg.get("allow_payload") is not True:
        print("[REFUSE] dom_xss: confirm and allow_payload must be true",
              flush=True)
        return []
    endpoints = cfg.get("endpoints") or []
    if not endpoints:
        print("[REFUSE] dom_xss: endpoints list is required", flush=True)
        return []

    pw = _browser()
    if pw is None:
        print("[SKIP] dom_xss: headless browser unavailable "
              "(DOM XSS needs one)", flush=True)
        return []
    scope = scope_mod.current_scope() if hasattr(scope_mod, "current_scope") else None
    host_allow = {(urlparse(t).hostname or "").lower() for t in targets}
    limit = int(cfg.get("max_payloads", 10))

    def allowed(candidate):
        if scope is not None:
            try:
                return scope.permits_url(candidate)
            except Exception:  # noqa: BLE001
                return False
        return (urlparse(candidate).hostname or "").lower() in host_allow

    browser = pw.chromium.launch(**_chrome_launch())
    try:
        for base in targets:
            ok, why = probe_reachable(requests.Session(), base)
            if not ok:
                unreachable_report(__name__, base, why)
                continue
            for endpoint in endpoints:
                for payload in PAYLOADS[:max(1, limit)]:
                    url = _url_for(base, endpoint, payload)
                    if not allowed(url):
                        continue
                    context = browser.new_context(ignore_https_errors=True)
                    page = context.new_page()
                    page.route("**/*", lambda route: (
                        route.continue_()
                        if route.request.url.startswith(("data:", "about:"))
                        or allowed(route.request.url) else route.abort()))
                    dialogs = []

                    def on_dialog(dialog):
                        dialogs.append(dialog.message or "dialog")
                        try:
                            dialog.dismiss()
                        except Exception:  # noqa: BLE001
                            pass

                    page.on("dialog", on_dialog)
                    try:
                        page.goto(url, wait_until="load", timeout=15000)
                        page.wait_for_timeout(700)
                        html = page.content()
                    except Exception:  # noqa: BLE001
                        html = ""
                    finally:
                        context.close()

                    if dialogs:
                        finding(
                            "HIGH",
                            f"DOM XSS (browser-confirmed): "
                            f"{endpoint.get('param') or 'hash'}",
                            url,
                            "payload executed after a client-side sink "
                            f"({dialogs[0]})",
                            html[:350],
                            confidence="confirmed")
                        break
                    if payload in html:
                        finding(
                            "MEDIUM",
                            f"DOM XSS candidate: "
                            f"{endpoint.get('param') or 'hash'}",
                            url,
                            "payload reached the DOM unescaped; no dialog "
                            "observed",
                            html[:350],
                            confidence="candidate")
                        break
    finally:
        browser.close()
        pw.stop()
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
