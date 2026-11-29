#!/usr/bin/env python3
"""soft404.py - shared catch-all detection for existence checks.

Single-page apps and reverse proxies answer 200 with the same shell for every
path, so "status == 200" is not evidence that a file, endpoint or debug panel
exists. Fetch one random path per origin, then compare candidate responses to
that control before reporting.

Used by harness.py's final filter and available to modules that need it.
"""
import hashlib
import re
import uuid
from urllib.parse import urljoin, urlsplit

import requests

_CACHE = {}


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _cache_key(origin: str, headers_key: str) -> str:
    return f"{origin}|{headers_key}"


def control(session: requests.Session, origin: str):
    """GET a random nonexistent path on `origin`, cached per origin+identity."""
    headers_key = hashlib.sha256(
        repr(sorted((session.headers or {}).items())).encode()).hexdigest()[:12]
    key = _cache_key(origin, headers_key)
    if key in _CACHE:
        return _CACHE[key]
    url = origin.rstrip("/") + "/" + uuid.uuid4().hex + ".txt"
    try:
        resp = session.get(url, timeout=10, allow_redirects=True, verify=False)
    except Exception:  # noqa: BLE001
        resp = None
    _CACHE[key] = resp
    return resp


def _normalized(resp):
    body = re.sub(r"\d+", "N", resp.text or "")
    return body[:800]


def is_soft_404(resp, ctrl) -> bool:
    """True when `resp` is the catch-all response `ctrl`."""
    if resp is None or ctrl is None:
        return False
    if resp.status_code != ctrl.status_code:
        return False

    def ctype(x):
        return (x.headers.get("Content-Type") or "").split(";")[0].strip().lower()

    if ctype(resp) != ctype(ctrl):
        return False
    a, b = _normalized(resp), _normalized(ctrl)
    if not a and not b:
        return True
    if abs(len(resp.text or "") - len(ctrl.text or "")) > max(
            32, int(0.05 * max(1, len(ctrl.text or "")))):
        return False
    return a[:800] == b[:800]


def looks_like_html(resp) -> bool:
    if resp is None:
        return False
    ct = (resp.headers.get("Content-Type") or "").lower()
    head = (resp.text or "").lstrip()[:200].lower()
    return ("text/html" in ct or head.startswith("<!doctype html")
            or head.startswith("<html"))
