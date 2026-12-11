#!/usr/bin/env python3
"""route_rank.py - prioritise discovered routes by likely impact.

Discovery produces hundreds of endpoints; request budgets are small. Rank by
object identity, state change, sensitive path, parameter density, and whether
the route came from real traffic (runtime/HAR) rather than a static guess.
"""
from __future__ import annotations

import re
from typing import Iterable, List
from urllib.parse import urlparse

STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
              ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4")
SENSITIVE_PATH = re.compile(
    r"(admin|internal|debug|config|setting|user|account|profile|member|team|"
    r"org|tenant|billing|payment|invoice|order|basket|cart|wallet|card|"
    r"transaction|transfer|withdraw|export|invite|token|key|secret|kyc|"
    r"document|file|report|audit|permission|role)", re.I)
UNSAFE_PATH = re.compile(
    r"(logout|signout|delete|remove|destroy|reset|revoke|unsubscribe|"
    r"deactivate|checkout|pay|transfer|withdraw|refund|change-password)", re.I)


def _method(route) -> str:
    return str(route.get("method") or "GET").upper()


def score(route) -> tuple:
    """Return (score, reasons) for one route."""
    path = str(route.get("path") or route.get("url") or "")
    parsed = urlparse(path)
    clean = parsed.path or "/"
    ext = clean.lower().rsplit(".", 1)[-1] if "." in clean else ""
    if any(clean.lower().endswith(e) for e in STATIC_EXT):
        return -1000, ["static asset"]

    total, reasons = 0, []
    if route.get("object_hint"):
        total += 40
        reasons.append("object")
    if _method(route) in ("POST", "PUT", "PATCH", "DELETE"):
        total += 25
        reasons.append("state-changing")
    if SENSITIVE_PATH.search(clean):
        total += 20
        reasons.append("sensitive-path")
    params = route.get("params") or []
    if params:
        add = min(30, 8 * len(params))
        total += add
        reasons.append(f"{len(params)} params")
    if route.get("source") in ("runtime", "har"):
        total += 10
        reasons.append(route.get("source"))
    if route.get("identity"):
        total += 5
        reasons.append("authenticated")
    if clean in ("/", "/index.html", "/home"):
        total -= 25
        reasons.append("landing-page")
    if re.fullmatch(r"/\d+(?:/\d+)*", clean):
        total -= 25
        reasons.append("numeric-only")
    if any(token in clean.lower() for token in
           ("socket.io", "/ws", "websocket", "/stream")):
        total -= 20
        reasons.append("streaming")
    if UNSAFE_PATH.search(clean):
        total -= 10
        reasons.append("destructive")
    return total, reasons


def rank(routes: Iterable[dict], limit: int = None) -> List[dict]:
    """Deduplicate and order routes by score, highest first."""
    seen, scored = set(), []
    for route in routes or []:
        method = _method(route)
        path = str(route.get("path") or route.get("url") or "")
        if not path:
            continue
        key = (method, path)
        if key in seen:
            continue
        seen.add(key)
        total, reasons = score(route)
        if total <= -1000:
            continue
        scored.append({**route, "rank_score": total,
                       "rank_reasons": reasons})
    scored.sort(key=lambda r: (-r["rank_score"],
                               str(r.get("path") or ""), _method(r)))
    return scored[:limit] if limit else scored


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(score({"method": "GET", "path": sys.argv[1] if len(sys.argv) > 1 else "/"}))
