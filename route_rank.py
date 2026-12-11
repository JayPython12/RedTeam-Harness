#!/usr/bin/env python3
"""route_rank.py - prioritise discovered routes for a specific consumer.

A uniform score is wrong: authz only replays GET/HEAD, injection only triages
GET, and flow/race need state-changing routes. Ranking is therefore
consumer-aware: non-actionable methods are filtered out before the window is
applied, so a 25-route budget is 25 routes the consumer can actually test.
"""
from __future__ import annotations

import re
from typing import Iterable, List
from urllib.parse import urlparse

STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
              ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4")
GET_CONSUMERS = {"injection", "authz"}
STATE_CONSUMERS = {"flow", "race", "objects"}
SENSITIVE_PATH = re.compile(
    r"(admin|internal|debug|config|setting|user|account|profile|member|team|"
    r"org|tenant|billing|payment|invoice|order|basket|cart|wallet|card|"
    r"transaction|transfer|withdraw|export|invite|token|key|secret|kyc|"
    r"document|file|report|audit|permission|role)", re.I)
UNSAFE_PATH = re.compile(
    r"(logout|signout|delete|remove|destroy|reset|revoke|unsubscribe|"
    r"deactivate|checkout|coupon|pay|transfer|withdraw|refund|change-password)",
    re.I)
SEARCH_PATH = re.compile(r"(search|query|filter|find|lookup|suggest)", re.I)
STREAM_PATH = re.compile(r"(socket\.io|/ws(?:/|$)|websocket|/stream|/events)", re.I)
OBJECT_PARAM = re.compile(
    r"(id|uid|uuid|guid|account|tenant|org|team|user|member|owner|order|"
    r"invoice|card|wallet|project|message|file|doc|item|product|report|"
    r"transaction|payment|basket|cart|email|username)", re.I)


def _method(route) -> str:
    return str(route.get("method") or "GET").upper()


def _is_object(route, clean: str, params) -> bool:
    if route.get("object_hint"):
        return True
    if re.search(r"/\d+(?:/|$)", clean):
        return True
    if re.search(r"\$\{[^}]+\}|\{[^}]+\}|:[A-Za-z_]\w*", clean):
        return True
    return any(OBJECT_PARAM.search(str(p)) for p in (params or []))


def score(route, consumer: str = None) -> tuple:
    """Return (score, reasons) for a route, optionally for one consumer."""
    method = _method(route)
    path = str(route.get("path") or route.get("url") or "")
    clean = urlparse(path).path or "/"

    if any(clean.lower().endswith(e) for e in STATIC_EXT):
        return -1000, ["static asset"]
    if consumer in GET_CONSUMERS and method not in ("GET", "HEAD"):
        return -1000, ["method filtered"]
    if consumer in STATE_CONSUMERS and method in ("GET", "HEAD") and not route.get("params"):
        return -1000, ["no state/params for state consumer"]

    total, reasons = 0, []
    params = route.get("params") or []
    object_hint = _is_object(route, clean, params)
    if re.fullmatch(r"/\d+(?:/\d+)*", clean):
        object_hint = False
    state = method in ("POST", "PUT", "PATCH", "DELETE")
    runtime = route.get("source") in ("runtime", "har")

    if consumer == "authz":
        if object_hint:
            total += 50
            reasons.append("object")
        if SENSITIVE_PATH.search(clean):
            total += 20
            reasons.append("sensitive-path")
        if params:
            total += min(10, 3 * len(params))
            reasons.append(f"{len(params)} params")
    elif consumer == "injection":
        if params:
            total += min(36, 12 * len(params))
            reasons.append(f"{len(params)} params")
        if SEARCH_PATH.search(clean):
            total += 10
            reasons.append("search-surface")
        if object_hint:
            total += 10
            reasons.append("object")
        if SENSITIVE_PATH.search(clean):
            total += 5
            reasons.append("sensitive-path")
    elif consumer in STATE_CONSUMERS:
        if state:
            total += 40
            reasons.append("state-changing")
        if object_hint:
            total += 20
            reasons.append("object")
        if params:
            total += min(20, 5 * len(params))
            reasons.append(f"{len(params)} params")
        if SENSITIVE_PATH.search(clean):
            total += 10
            reasons.append("sensitive-path")
    else:
        if object_hint:
            total += 40
            reasons.append("object")
        if state:
            total += 25
            reasons.append("state-changing")
        if SENSITIVE_PATH.search(clean):
            total += 20
            reasons.append("sensitive-path")
        if params:
            total += min(30, 8 * len(params))
            reasons.append(f"{len(params)} params")

    if runtime:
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
    if STREAM_PATH.search(clean) or any(
            str(p).lower() in ("eio", "transport", "sid") for p in params):
        if consumer in GET_CONSUMERS:
            return -1000, ["streaming filtered"]
        total -= 20
        reasons.append("streaming")
    if UNSAFE_PATH.search(clean):
        total -= 10
        reasons.append("destructive")
    object_segments = len(re.findall(
        r"\$\{[^}]+\}|\{[^}]+\}|/\d+(?=/|$)", clean))
    if object_segments > 1:
        total -= 10 * (object_segments - 1)
        reasons.append("derived-view")
    return total, reasons


def rank(routes: Iterable[dict], limit: int = None) -> List[dict]:
    """Deduplicate and order routes by the default (consumer-neutral) score."""
    return rank_for(None, routes, limit)


def rank_for(consumer: str, routes: Iterable[dict],
             limit: int = None) -> List[dict]:
    """Deduplicate and order routes for one consumer."""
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
        total, reasons = score(route, consumer)
        if total <= -1000:
            continue
        scored.append({**route, "rank_score": total,
                       "rank_reasons": reasons})
    scored.sort(key=lambda r: (-r["rank_score"],
                               str(r.get("path") or ""), _method(r)))
    return scored[:limit] if limit else scored


if __name__ == "__main__":  # pragma: no cover
    import sys
    consumer = sys.argv[1] if len(sys.argv) > 1 else None
    path = sys.argv[2] if len(sys.argv) > 2 else "/"
    print(score({"method": "GET", "path": path}, consumer))
