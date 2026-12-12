#!/usr/bin/env python3
"""transactions.py - one canonical request/response store for the harness.

Every acquisition source (static discovery, headless Chrome, HAR/proxy import)
writes the same records. Modules read the derived route graph instead of
re-crawling independently.

The store never keeps credential header values: Authorization, Cookie,
Set-Cookie, API keys, and CSRF tokens are replaced with "<redacted>". Bodies
are capped at 512 KiB and marked when truncated.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional
from urllib.parse import parse_qsl, urlparse

BODY_LIMIT = 512 * 1024
REDACT_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "api-key",
    "x-auth-token", "x-csrf-token", "x-xsrf-token", "proxy-authorization",
}
STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
OBJECT_PARAM = re.compile(
    r"(id|uid|uuid|guid|account|tenant|org|team|user|member|owner|order|"
    r"invoice|card|wallet|project|message|file|doc|item|product|report|"
    r"transaction|payment|basket|cart|email|username)", re.I)

SCHEMA = """
CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    identity TEXT,
    parent_id INTEGER,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    status INTEGER,
    request_headers TEXT,
    request_body TEXT,
    response_headers TEXT,
    response_body TEXT,
    resource_type TEXT
);
CREATE INDEX IF NOT EXISTS idx_tx_url ON transactions(url);
CREATE INDEX IF NOT EXISTS idx_tx_source ON transactions(source);
CREATE TABLE IF NOT EXISTS routes (
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    params TEXT NOT NULL,
    transport TEXT,
    source TEXT,
    object_hint INTEGER NOT NULL DEFAULT 0,
    state_changing INTEGER NOT NULL DEFAULT 0,
    identity TEXT,
    PRIMARY KEY (method, path)
);
"""


def _redact_headers(headers) -> Dict[str, str]:
    out = {}
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except Exception:  # noqa: BLE001
            return {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            out[str(k)] = "<redacted>" if str(k).lower() in REDACT_HEADERS else str(v)
    elif isinstance(headers, list):
        for item in headers:
            if isinstance(item, dict) and "name" in item:
                k = str(item["name"])
                out[k] = ("<redacted>" if k.lower() in REDACT_HEADERS
                          else str(item.get("value", "")))
    return out


def _cap(text) -> Optional[str]:
    if text is None:
        return None
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    text = str(text)
    if len(text) > BODY_LIMIT:
        return text[:BODY_LIMIT] + "\n<truncated>"
    return text


def _route_from_url(method: str, url: str, params: Iterable[str] = ()):
    p = urlparse(url)
    path = p.path or "/"
    query = dict(parse_qsl(p.query, keep_blank_values=True))
    merged = sorted({str(x) for x in params} | set(query))
    object_hint = bool(re.search(r"/\d+(?:/|$)", path)) or any(
        OBJECT_PARAM.search(x) for x in merged)
    return {
        "method": (method or "GET").upper(),
        "path": path,
        "params": merged[:25],
        "transport": "query" if query else ("path" if params else "unknown"),
        "object_hint": object_hint,
        "state_changing": (method or "GET").upper() in STATE_METHODS,
    }


class Store:
    def __init__(self, path: str):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def record(self, method: str, url: str, status: Optional[int] = None,
               request_headers=None, request_body=None,
               response_headers=None, response_body=None,
               identity: str = None, source: str = "unknown",
               parent_id: int = None, resource_type: str = None) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO transactions (ts, source, identity, parent_id, "
                "method, url, status, request_headers, request_body, "
                "response_headers, response_body, resource_type) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (time.time(), source, identity, parent_id,
                 (method or "GET").upper(), url, status,
                 json.dumps(_redact_headers(request_headers or {})),
                 _cap(request_body),
                 json.dumps(_redact_headers(response_headers or {})),
                 _cap(response_body), resource_type))
            self._conn.commit()
            return int(cur.lastrowid)

    def add_routes(self, routes: Iterable[dict], identity: str = None):
        rows = []
        for route in routes or []:
            method = str(route.get("method") or "GET").upper()
            path = route.get("path") or route.get("url") or ""
            if not path:
                continue
            base = _route_from_url(method, path, route.get("params") or [])
            base["transport"] = route.get("transport") or base["transport"]
            base["source"] = route.get("source") or "unknown"
            base["identity"] = identity
            rows.append(base)
        with self._lock:
            for row in rows:
                self._conn.execute(
                    "INSERT INTO routes (method, path, params, transport, "
                    "source, object_hint, state_changing, identity) "
                    "VALUES (?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(method, path) DO UPDATE SET "
                    "params=CASE WHEN json_array_length(excluded.params) > "
                    "json_array_length(routes.params) THEN excluded.params "
                    "ELSE routes.params END, "
                    "transport=CASE WHEN excluded.transport='unknown' THEN "
                    "routes.transport ELSE excluded.transport END, "
                    "source=CASE WHEN excluded.source='unknown' THEN "
                    "routes.source ELSE excluded.source END, "
                    "object_hint=MAX(routes.object_hint, excluded.object_hint), "
                    "state_changing=MAX(routes.state_changing, "
                    "excluded.state_changing), "
                    "identity=COALESCE(excluded.identity, routes.identity)",
                    (row["method"], row["path"], json.dumps(row["params"]),
                     row["transport"], row["source"], int(row["object_hint"]),
                     int(row["state_changing"]), row["identity"]))
            self._conn.commit()

    def derive_routes(self):
        with self._lock:
            rows = self._conn.execute(
                "SELECT method, url FROM transactions").fetchall()
        routes = [_route_from_url(m, u) for m, u in rows]
        self.add_routes(routes)
        return routes

    def routes(self) -> List[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT method, path, params, transport, source, object_hint, "
                "state_changing, identity FROM routes "
                "ORDER BY path, method").fetchall()
        out = []
        for method, path, params, transport, source, obj, state, ident in rows:
            try:
                parsed = json.loads(params or "[]")
            except Exception:  # noqa: BLE001
                parsed = []
            out.append({"method": method, "path": path, "params": parsed,
                        "transport": transport, "source": source,
                        "object_hint": bool(obj),
                        "state_changing": bool(state), "identity": ident})
        return out

    def route_graph(self, object_only: bool = False) -> List[dict]:
        routes = self.routes()
        if object_only:
            return [r for r in routes if r["object_hint"]]
        return routes

    def transactions(self, limit: int = None) -> List[dict]:
        query = ("SELECT id, source, identity, parent_id, method, url, status, "
                 "request_headers, request_body, response_headers, "
                 "response_body, resource_type, ts FROM transactions "
                 "ORDER BY id")
        if limit:
            query += f" LIMIT {int(limit)}"
        with self._lock:
            rows = self._conn.execute(query).fetchall()
        out = []
        for row in rows:
            out.append({
                "id": row[0], "source": row[1], "identity": row[2],
                "parent_id": row[3], "method": row[4], "url": row[5],
                "status": row[6],
                "request_headers": json.loads(row[7] or "{}"),
                "request_body": row[8],
                "response_headers": json.loads(row[9] or "{}"),
                "response_body": row[10],
                "resource_type": row[11],
                "ts": row[12],
            })
        return out

    def summary(self) -> dict:
        with self._lock:
            total = self._conn.execute(
                "SELECT COUNT(*) FROM transactions").fetchone()[0]
            by_source = dict(self._conn.execute(
                "SELECT source, COUNT(*) FROM transactions GROUP BY source"))
            routes = self._conn.execute("SELECT COUNT(*) FROM routes").fetchone()[0]
        return {"transactions": total, "routes": routes, "by_source": by_source}

    def close(self):
        with self._lock:
            self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


if __name__ == "__main__":  # pragma: no cover
    import sys
    if len(sys.argv) < 2:
        print("usage: transactions.py <store.db> [--summary]")
        raise SystemExit(2)
    store = Store(sys.argv[1])
    print(json.dumps(store.summary(), indent=2))
    store.close()
