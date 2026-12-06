#!/usr/bin/env python3
"""cache_poison.py - web cache poisoning and deception probes.

Depth beyond a single canary:
  * cache-status baseline (X-Cache, CF-Cache-Status, Age, Vary)
  * unkeyed header/query/cookie canaries with clean-response confirmation
  * parameter cloaking (duplicate, semicolon, encoded delimiters)
  * host/proto/prefix/original-URL reflection
  * cache deception paths and sensitive-body markers
  * Vary analysis and cache-key evidence

Probes are read-only GETs with unique, harmless canaries. They can still seed a
shared cache; use an authorized scope, low rate, and a unique path/query where
possible. No cache purge API is assumed.
"""
import re
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()
FINDINGS = []
_SEEN = set()

CACHE_HEADERS = (
    "X-Cache", "X-Cache-Status", "X-Proxy-Cache", "CF-Cache-Status",
    "Age", "Vary", "Cache-Control", "CDN-Cache-Control", "Surrogate-Control",
    "ETag", "Last-Modified", "Expires",
)

UNKEYED_HEADERS = (
    "X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Proto",
    "X-Forwarded-Port", "X-Forwarded-Prefix", "X-Original-URL",
    "X-Rewrite-URL", "X-Host", "X-HTTP-Method-Override", "Forwarded",
)

HOST_HEADERS = (
    "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port",
    "X-Forwarded-Prefix", "X-Original-URL", "X-Rewrite-URL", "Host",
)

QUERY_PARAMS = (
    "utm_source", "utm_campaign", "fbclid", "gclid", "callback",
    "lang", "sort", "page", "q", "redirect",
)

DECEPTION_PATHS = (
    "/account/..%2fstatic/app.js",
    "/account/..;/static/app.js",
    "/account/%2e%2e/static/app.js",
    "/profile/..%2fstatic/style.css",
    "/api/user/..%2fstatic/logo.png",
    "/api/user/..;/static/app.js",
    "//static/app.js",
)

SENSITIVE_MARKERS = (
    '"email"', '"token"', '"user"', '"apikey"', '"api_key"',
    '"authorization"', '"session"', '"password"', '"phone"',
)


def finding(severity, title, url, detail="", evidence=""):
    key = (title, url)
    if key in _SEEN:
        return
    _SEEN.add(key)
    f = {
        "module": "cache_poison",
        "severity": severity,
        "title": title,
        "url": url,
        "detail": detail,
        "evidence": evidence[:500],
    }
    FINDINGS.append(f)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   {url}")
    if evidence:
        print(f"   {evidence[:180]}")


def _session():
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    return s


def _cache_headers(response):
    return {name: response.headers.get(name)
            for name in CACHE_HEADERS if response.headers.get(name)}


def _cache_state(headers):
    text = " ".join(str(value).upper() for value in headers.values())
    if any(marker in text for marker in
           ("HIT", "TCP_HIT", "REVALIDATED", "HITP")):
        return "HIT"
    if any(marker in text for marker in
           ("MISS", "BYPASS", "DYNAMIC", "EXPIRED")):
        return "MISS"
    return "UNKNOWN"


def _cacheable(response):
    cache_control = (response.headers.get("Cache-Control") or "").lower()
    if "no-store" in cache_control or "private" in cache_control:
        return False
    return (response.status_code in (200, 203, 204, 301, 302, 307, 308, 404)
            or response.headers.get("Age") is not None)


def _contains(response, canary):
    if canary in (response.text or ""):
        return True
    for value in response.headers.values():
        if canary in str(value):
            return True
    return False


def _replace_query(url, updates):
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(updates)
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(query), parts.fragment))


def _with_query(url, param, value):
    return _replace_query(url, {param: value})


def cache_baseline(url, session):
    """Record cache status and whether the response looks cacheable."""
    try:
        first = session.get(url, verify=False, timeout=8, allow_redirects=False)
        second = session.get(url, verify=False, timeout=8, allow_redirects=False)
    except Exception:
        return None
    headers = _cache_headers(first)
    state = _cache_state(headers)
    age = first.headers.get("Age")
    vary = first.headers.get("Vary")
    if state == "HIT" or age is not None:
        finding("LOW", "Cacheable response observed", url,
                f"cache={state} age={age or '-'} vary={vary or '-'}",
                str(headers))
    if state == "HIT" and not vary:
        finding("LOW", "Cache HIT without Vary header", url,
                "Shared cache may key only on URL", str(headers))
    return {"state": state, "headers": headers, "cacheable": _cacheable(first)}


def canary_header_sweep(url, session):
    for header in UNKEYED_HEADERS:
        canary = f"cp-{uuid.uuid4().hex[:10]}.canary.test"
        try:
            injected = session.get(
                url, headers={header: canary}, verify=False, timeout=8,
                allow_redirects=False)
            if not _contains(injected, canary):
                continue
            clean = session.get(url, verify=False, timeout=8,
                                allow_redirects=False)
            if _contains(clean, canary):
                finding("CRITICAL", f"Cache poisoning via {header}", url,
                        f"canary {canary} served on clean follow-up",
                        str(_cache_headers(clean)))
            else:
                finding("MEDIUM", f"Header reflected without cache confirmation: {header}",
                        url, f"{header}: {canary}", injected.text[:300])
        except Exception:
            pass


def canary_query_sweep(url, session):
    for param in QUERY_PARAMS:
        canary = f"cp-{uuid.uuid4().hex[:10]}"
        probe = _with_query(url, param, canary)
        try:
            injected = session.get(probe, verify=False, timeout=8,
                                   allow_redirects=False)
            if not _contains(injected, canary):
                continue
            clean = session.get(url, verify=False, timeout=8,
                                allow_redirects=False)
            if _contains(clean, canary):
                finding("CRITICAL", f"Cache poisoning via query parameter {param}",
                        url, f"unkeyed {param} canary served on clean follow-up",
                        str(_cache_headers(clean)))
        except Exception:
            pass


def canary_cookie_sweep(url, session):
    canary = f"cp-{uuid.uuid4().hex[:10]}"
    try:
        injected = session.get(url, cookies={"cp_canary": canary},
                               verify=False, timeout=8, allow_redirects=False)
        if not _contains(injected, canary):
            return
        clean = session.get(url, verify=False, timeout=8, allow_redirects=False)
        if _contains(clean, canary):
            finding("HIGH", "Cache poisoning via unkeyed cookie", url,
                    "cookie canary served on clean follow-up",
                    str(_cache_headers(clean)))
    except Exception:
        pass


def parameter_cloaking(url, session):
    parts = urlsplit(url)
    base_query = dict(parse_qsl(parts.query, keep_blank_values=True))
    variants = []
    for suffix in ("&a=2", ";a=2", "%3ba=2", "%26a=2"):
        variants.append((parts.path + "?" + urlencode(base_query) + suffix,
                         f"query suffix {suffix}"))
    for probe, label in variants:
        probe_url = urlunsplit((parts.scheme, parts.netloc, probe,
                                "", parts.fragment))
        try:
            injected = session.get(probe_url, verify=False, timeout=8,
                                   allow_redirects=False)
            clean = session.get(url, verify=False, timeout=8,
                                allow_redirects=False)
            if injected.text == clean.text:
                continue
            headers = _cache_headers(injected)
            if _cache_state(headers) == "HIT" or headers.get("Age"):
                finding("MEDIUM", f"Cache parameter cloaking candidate: {label}",
                        probe_url,
                        "different body with cache evidence; verify cache-key parsing",
                        str(headers))
        except Exception:
            pass


def host_header_reflection(url, session):
    canary = f"cp-{uuid.uuid4().hex[:10]}.canary.test"
    for header in HOST_HEADERS:
        try:
            response = session.get(
                url, headers={header: canary}, verify=False, timeout=8,
                allow_redirects=False)
            reflected = canary in (response.text or "")
            location = response.headers.get("Location", "")
            if not reflected and canary in location:
                reflected = True
            if reflected:
                finding("HIGH", f"Host-header reflection: {header}", url,
                        f"{header}: {canary}",
                        f"Location={location or '-'} "
                        f"cache={_cache_state(_cache_headers(response))}")
        except Exception:
            pass


def cache_deception(url, session):
    base = url.rstrip("/")
    for path in DECEPTION_PATHS:
        probe = base + path
        try:
            response = session.get(probe, verify=False, timeout=8,
                                   allow_redirects=False)
        except Exception:
            continue
        content_type = (response.headers.get("Content-Type") or "").lower()
        body = (response.text or "").lower()
        headers = _cache_headers(response)
        cache_state = _cache_state(headers)
        sensitive = any(marker.strip('"') in body for marker in SENSITIVE_MARKERS)
        if sensitive and any(x in content_type for x in ("javascript", "css", "image")):
            finding("HIGH", "Cache deception: sensitive body served as static",
                    probe, f"Content-Type: {content_type} cache={cache_state}",
                    response.text[:300])
        elif cache_state == "HIT" and any(x in content_type for x in
                                         ("javascript", "css", "image")):
            finding("MEDIUM", "Potential cache deception (static HIT on traversal)",
                    probe, f"Content-Type: {content_type} cache={cache_state}",
                    str(headers))


def vary_analysis(url, session, baseline=None):
    if not baseline:
        return
    headers = baseline.get("headers") or {}
    vary = (headers.get("Vary") or "").lower()
    if baseline.get("state") == "HIT" and vary:
        missing = [name for name in UNKEYED_HEADERS
                   if name.lower() not in vary]
        if len(missing) == len(UNKEYED_HEADERS):
            finding("LOW", "Cache Vary does not cover forwarded/host headers",
                    url, f"Vary: {vary}", str(headers))


def run(targets, auth_token=None, **_):
    FINDINGS.clear()
    _SEEN.clear()
    session = _session()
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"
    for url in targets:
        ok, reason = probe_reachable(session, url)
        if not ok:
            unreachable_report(__name__, url, reason)
            continue

        print(f"\033[1;35m[*] Cache poison → {url}\033[0m")
        baseline = cache_baseline(url, session)
        canary_header_sweep(url, session)
        canary_query_sweep(url, session)
        canary_cookie_sweep(url, session)
        parameter_cloaking(url, session)
        host_header_reflection(url, session)
        cache_deception(url, session)
        vary_analysis(url, session, baseline)
    return FINDINGS
