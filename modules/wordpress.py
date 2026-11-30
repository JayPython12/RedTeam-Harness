#!/usr/bin/env python3
"""wordpress.py - WordPress + plugin surface discovery.

Black-box only. This module does NOT read PHP source and does NOT perform
authenticated role differentials. It answers: what is running, which plugins
and versions are exposed, and which unauthenticated surfaces leak data or
files?

Covered:
- WordPress detection + core version (generator meta)
- Plugin slugs + readme.txt versions (for manual CVE mapping)
- REST API exposure, unauthenticated user enumeration, settings/plugins leak
- XML-RPC enabled (system.listMethods)
- debug.log exposure, wp-config backups, uploads/plugins directory listing
- Author enumeration via /?author=1 redirect

Deliberately not covered:
- plugin PHP source review, nonce/capability logic, authenticated BOLA/BFLA
- invoking admin-ajax actions (a GET can mutate on badly written plugins)
- version-to-CVE lookup (use WPScan or the plugin changelog)
"""
import json
import re
from typing import List
from urllib.parse import urljoin, urlparse

import requests

try:
    from modules.soft404 import control as soft_control, is_soft_404, looks_like_html
except ImportError:  # direct execution from modules/
    import sys
    sys.path.insert(0, ".")
    from soft404 import control as soft_control, is_soft_404, looks_like_html

requests.packages.urllib3.disable_warnings()

FINDINGS = []
_SEEN = set()


def finding(severity, title, url, detail="", evidence=""):
    key = (title, url)
    if key in _SEEN:
        return
    _SEEN.add(key)
    f = {"module": "wordpress", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _get(session, url, **kw):
    try:
        return session.get(url, timeout=10, verify=False, allow_redirects=True, **kw)
    except Exception:  # noqa: BLE001
        return None


def _json(resp):
    if resp is None or resp.status_code != 200:
        return None
    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "json" not in ctype:
        return None
    try:
        return resp.json()
    except Exception:  # noqa: BLE001
        return None


def _wp_signals(body, headers):
    body = body or ""
    hdrs = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()).lower()
    signals = 0
    if re.search(r'<meta[^>]+name=["\']generator["\'][^>]+WordPress', body, re.I):
        signals += 2
    if "/wp-content/" in body or "/wp-includes/" in body:
        signals += 1
    if "/wp-json/" in body:
        signals += 1
    if "wp-json" in hdrs or "wordpress" in hdrs:
        signals += 1
    return signals


def _version(body):
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+([\w.\-]+)',
                  body or "", re.I)
    return m.group(1) if m else None


PLUGIN_RE = re.compile(r'/wp-content/plugins/([a-z0-9][a-z0-9._-]{1,64})', re.I)
VERSION_RE = re.compile(r'(?im)^\s*(?:stable tag|version)\s*:\s*([0-9][\w.\-]*)')


def _plugins(body):
    out = []
    for slug in PLUGIN_RE.findall(body or ""):
        slug = slug.lower().rstrip("/")
        if slug not in out:
            out.append(slug)
    return out[:25]


CORE_NS = {"wp", "oembed", "wp-site-health", "wp-block-editor", "wp-abilities"}


def _rest_slugs(session, base):
    """Plugin slugs implied by REST namespaces, e.g. wp-statistics/v2."""
    data = _json(_get(session, urljoin(base, "/wp-json/")))
    if not isinstance(data, dict):
        return []
    out = []
    for ns in list(data.get("namespaces") or []) + list((data.get("routes") or {}).keys()):
        slug = str(ns).strip("/").split("/")[0].lower()
        if slug and slug not in CORE_NS and re.match(r"^[a-z0-9][a-z0-9._-]+$", slug):
            if slug not in out:
                out.append(slug)
    return out


def enumerate_plugins(session, base):
    home = _get(session, base)
    body = (home.text if home is not None else "") or ""
    slugs = _plugins(body)
    for slug in _rest_slugs(session, base):
        if slug not in slugs:
            slugs.append(slug)
    # Pull plugin references from a few same-origin scripts too.
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', body, re.I)[:6]:
        if src.startswith(("http://", "https://")) and urlparse(src).netloc != urlparse(base).netloc:
            continue
        js = _get(session, urljoin(base, src))
        if js is not None:
            for slug in _plugins(js.text):
                if slug not in slugs:
                    slugs.append(slug)

    found = []
    for slug in slugs:
        version = None
        readme_url = urljoin(base, f"/wp-content/plugins/{slug}/readme.txt")
        r = _get(session, readme_url)
        if r is not None and r.status_code == 200 and "text/html" not in (
                r.headers.get("Content-Type") or "").lower():
            m = VERSION_RE.search(r.text or "")
            version = m.group(1) if m else None
            found.append((slug, version))
            finding("LOW", f"Plugin readme exposed: {slug}", readme_url,
                    f"version={version or 'unknown'} — map manually against CVEs",
                    (r.text or "")[:200])
        else:
            found.append((slug, None))
    return found


def rest_checks(session, base, ctrl):
    index = _get(session, urljoin(base, "/wp-json/"))
    data = _json(index)
    if not isinstance(data, dict) or "routes" not in data:
        return
    routes = data.get("routes") or {}
    namespaces = data.get("namespaces") or []
    finding("INFO", "WordPress REST API exposed", urljoin(base, "/wp-json/"),
            f"{len(routes)} routes, namespaces={namespaces[:6]}")

    users = _json(_get(session, urljoin(base, "/wp-json/wp/v2/users?per_page=100")))
    if isinstance(users, list) and users:
        sample = [u.get("slug") or u.get("name") for u in users[:5] if isinstance(u, dict)]
        if any(sample):
            finding("MEDIUM", "REST API user enumeration", urljoin(base, "/wp-json/wp/v2/users"),
                    f"{len(users)} user records", json.dumps(users[:1])[:400])

    settings = _json(_get(session, urljoin(base, "/wp-json/wp/v2/settings")))
    if isinstance(settings, dict) and settings:
        finding("HIGH", "REST settings readable without auth",
                urljoin(base, "/wp-json/wp/v2/settings"),
                f"keys={list(settings)[:8]}", json.dumps(settings)[:400])

    plugins = _json(_get(session, urljoin(base, "/wp-json/wp/v2/plugins")))
    if isinstance(plugins, list) and plugins:
        finding("CRITICAL", "REST plugin management readable without auth",
                urljoin(base, "/wp-json/wp/v2/plugins"),
                f"{len(plugins)} plugins", json.dumps(plugins[:1])[:400])


XMLRPC = ('<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName>'
          '<params></params></methodCall>')


def xmlrpc_check(session, base):
    url = urljoin(base, "/xmlrpc.php")
    try:
        r = session.post(url, data=XMLRPC, timeout=10, verify=False,
                         headers={"Content-Type": "text/xml"})
    except Exception:  # noqa: BLE001
        return
    if r.status_code == 200 and ("wp.getUsersBlogs" in r.text or "system.multicall" in r.text):
        finding("LOW", "XML-RPC enabled", url,
                "system.multicall present — brute-force/amplification surface",
                r.text[:300])


def file_checks(session, base, ctrl):
    def check(path, needles, sev, title, expect_json=False):
        url = urljoin(base, path)
        r = _get(session, url)
        if r is None or r.status_code != 200 or is_soft_404(r, ctrl):
            return
        if looks_like_html(r) and not expect_json:
            return
        body = r.text or ""
        if any(n in body for n in needles):
            finding(sev, title, url, f"matched {needles[0]}", body[:400])

    check("/wp-content/debug.log",
          ("PHP Warning", "PHP Notice", "PHP Fatal error", "Stack trace"),
          "HIGH", "WordPress debug.log exposed")
    for path in ("/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.old",
                 "/wp-config.php.save", "/wp-config.txt"):
        check(path, ("DB_PASSWORD", "table_prefix", "DB_NAME"),
              "CRITICAL", f"wp-config backup exposed: {path}")

    for path, label in (("/wp-content/uploads/", "uploads"),
                        ("/wp-content/plugins/", "plugins")):
        url = urljoin(base, path)
        r = _get(session, url)
        if r is not None and r.status_code == 200 and is_soft_404(r, ctrl) is False:
            if f"Index of /wp-content/{label}" in (r.text or ""):
                finding("MEDIUM", f"Directory listing enabled: {path}", url,
                        "Index page exposes file names", r.text[:300])


def author_enum(session, base):
    url = base.rstrip("/") + "/?author=1"
    try:
        r = session.get(url, timeout=10, verify=False, allow_redirects=False)
    except Exception:  # noqa: BLE001
        return
    loc = r.headers.get("Location") or ""
    if r.status_code in (301, 302, 303, 307, 308) and "/author/" in loc:
        finding("LOW", "Author enumeration via ?author=1", url,
                f"redirects to {loc}", f"Location: {loc}")


def run(targets: List[str], **_ignored):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})

    for target in targets:
        base = target if target.startswith(("http://", "https://")) else "http://" + target
        r = _get(session, base)
        if r is None:
            print(f"[SKIP] wordpress: {base} unreachable", flush=True)
            continue
        body = r.text or ""
        if _wp_signals(body, r.headers) < 2:
            print(f"[SKIP] wordpress: {base} does not look like WordPress", flush=True)
            continue

        ctrl = soft_control(session, f"{urlparse(base).scheme}://{urlparse(base).netloc}")
        version = _version(body)
        finding("INFO", "WordPress detected", base,
                f"version={version or 'unknown'}")
        print(f"\033[1;35m[*] WordPress → {base} (core={version or '?'})\033[0m")

        plugins = enumerate_plugins(session, base)
        if plugins:
            summary = ", ".join("%s@%s" % (s, v or "?") for s, v in plugins)
            print(f"    plugins: {summary}")
        rest_checks(session, base, ctrl)
        xmlrpc_check(session, base)
        file_checks(session, base, ctrl)
        author_enum(session, base)

    return FINDINGS


if __name__ == "__main__":
    import sys
    for t in (sys.argv[1:] or ["http://localhost:8080"]):
        run([t])
    print(json.dumps(FINDINGS, indent=2))
