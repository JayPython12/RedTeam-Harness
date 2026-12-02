#!/usr/bin/env python3
"""Behavioural test for modules/sqli_extract.py.

The mock behaves like a real UNION sink: it requires the correct closer and
column count, and renders the selected values back into JSON. That forces the
module to discover `'))` + 10 columns instead of hard-coding a quote style.
"""
import contextlib
import importlib
import io
import json
import re
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.sqli_extract as S
importlib.reload(S)

CAP = []
S.finding = (lambda sev, title, url, detail="", evidence="",
             confidence="confirmed": CAP.append((sev, title, url)))
MODE = "vuln"
COLUMNS = 10

ROW_KEYS = ["id", "name", "description", "price", "deluxePrice", "image",
            "alternateImages", "createdAt", "updatedAt", "deletedAt"]


def _split_select(expr):
    return [p.strip() for p in re.split(r",(?![^()]*\))", expr)]


def _value(expr):
    if expr.upper() == "NULL":
        return None
    if re.fullmatch(r"-?\d+", expr):
        return int(expr)
    if expr == "sqlite_version()":
        return "3.45.1"
    return expr


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        if q == "test":
            return self._send(200, json.dumps(
                {"status": "success", "data": [{k: 1 for k in ROW_KEYS}]}))
        if "UNION SELECT" not in q:
            return self._send(200, '{"status":"success","data":[]}')
        if MODE == "fixed" or not q.startswith("test')) "):
            return self._send(
                500, '{"error":"SQLITE_ERROR: SELECTs to the left and right '
                     'of UNION do not have the same number of result columns"}')
        expr = q.split("UNION SELECT", 1)[1]
        expr = re.sub(r"--.*$", "", expr).strip()
        values = [_value(p) for p in _split_select(expr)]
        if any("(" in str(v) and not str(v).startswith("3.45") for v in values):
            return self._send(500, '{"error":"SQLITE_ERROR: no such function"}')
        if len(values) != COLUMNS:
            return self._send(
                500, '{"error":"SQLITE_ERROR: SELECTs to the left and right '
                     'of UNION do not have the same number of result columns"}')
        row = {k: v for k, v in zip(ROW_KEYS, values)}
        return self._send(200, json.dumps({"status": "success", "data": [row]}))


def run_case(name, mode, check):
    global MODE
    MODE = mode
    CAP.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    cfg = {"confirm": True, "endpoint": "/rest/products/search", "param": "q",
           "method": "GET", "quote": "'", "comment": "-- -", "max_columns": 12}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            S.run([base], sqli=path)
    finally:
        srv.shutdown()
    ok = check(CAP)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(CAP)} findings")
    return ok


def main():
    results = [
        run_case("vulnerable: auto-discovers ')) + 10 columns", "vuln",
                 lambda c: any(s == "CRITICAL" and "sqlite_version" in t
                               for s, t, _ in c)),
        run_case("fixed: UNION rejected -> no extraction", "fixed",
                 lambda c: len(c) == 0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
