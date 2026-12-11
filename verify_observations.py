#!/usr/bin/env python3
"""Behavioural tests for the transaction store and HAR ingestion."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import transactions
import har_ingest


def check(label, ok):
    print(f"[{'PASS' if ok else 'FAIL'}] {label}")
    return bool(ok)


def main():
    results = []
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "tx.db"
        store = transactions.Store(db)

        store.record(
            "GET", "https://app.test/api/orders/42?expand=items", 200,
            request_headers={"Authorization": "Bearer secret",
                             "Cookie": "sid=abc", "Accept": "application/json"},
            response_headers={"Content-Type": "application/json",
                              "Set-Cookie": "sid=zzz"},
            response_body='{"email":"a@example.test"}',
            source="test", identity="owner")
        summary = store.summary()
        results.append(check("store counts transactions",
                             summary["transactions"] == 1))
        row = store._conn.execute(
            "SELECT request_headers, response_headers FROM transactions"
        ).fetchone()
        req_h, resp_h = json.loads(row[0]), json.loads(row[1])
        results.append(check("credential headers redacted",
                             req_h["Authorization"] == "<redacted>"
                             and req_h["Cookie"] == "<redacted>"
                             and resp_h["Set-Cookie"] == "<redacted>"))
        results.append(check("non-secret header retained",
                             req_h["Accept"] == "application/json"))

        store.add_routes([
            {"method": "GET", "path": "/api/orders/42", "params": ["expand"]},
            {"method": "POST", "path": "/api/orders", "params": []},
            {"method": "GET", "path": "/api/config", "params": []},
        ])
        graph = store.route_graph(object_only=True)
        results.append(check("object route derived",
                             any(r["path"] == "/api/orders/42" for r in graph)))
        results.append(check("state-changing route marked",
                             any(r["method"] == "POST" and r["state_changing"]
                                 for r in store.route_graph())))
        results.append(check("non-object route excluded",
                             not any(r["path"] == "/api/config" for r in graph)))
        store.close()

        har = {
            "log": {"entries": [
                {
                    "_resourceType": "xhr",
                    "request": {
                        "method": "GET",
                        "url": "https://app.test/api/orders/42?expand=items",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer secret"},
                            {"name": "Accept", "value": "application/json"},
                        ],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type",
                                     "value": "application/json"}],
                        "content": {"mimeType": "application/json",
                                    "text": '{"email":"a@example.test"}'},
                    },
                },
                {
                    "_resourceType": "xhr",
                    "request": {
                        "method": "POST",
                        "url": "https://app.test/api/login",
                        "headers": [{"name": "Content-Type",
                                     "value": "application/json"}],
                        "postData": {"text": '{"email":"a","password":"b"}'},
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type",
                                     "value": "application/json"}],
                        "content": {"mimeType": "application/json",
                                    "text": '{"token":"t"}'},
                    },
                },
                {
                    "_resourceType": "script",
                    "request": {"method": "GET",
                                "url": "https://cdn.test/app.js",
                                "headers": []},
                    "response": {"status": 200, "headers": [],
                                 "content": {"mimeType": "text/javascript",
                                             "text": "x"}},
                },
            ]}
        }
        har_path = Path(d) / "sample.har"
        har_path.write_text(json.dumps(har))
        db2 = Path(d) / "har.db"
        store2 = transactions.Store(db2)
        endpoints, routes = har_ingest.ingest(
            str(har_path), store=store2, target="https://app.test")
        results.append(check("HAR filters third-party host",
                             store2.summary()["transactions"] == 2))
        results.append(check("HAR extracts GET route",
                             any(r["method"] == "GET" and
                                 "orders/42" in r["path"] for r in routes)))
        results.append(check("HAR extracts POST body fields",
                             any(r["method"] == "POST" and
                                 "email" in r["params"] for r in routes)))
        routes2 = store2.route_graph(object_only=True)
        results.append(check("HAR derives object route",
                             any("orders/42" in r["path"] for r in routes2)))
        har_req = store2._conn.execute(
            "SELECT request_headers FROM transactions WHERE method='GET'"
        ).fetchone()
        results.append(check("HAR header redaction",
                             json.loads(har_req[0])["Authorization"]
                             == "<redacted>"))
        store2.close()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
