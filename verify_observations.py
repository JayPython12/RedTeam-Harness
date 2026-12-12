#!/usr/bin/env python3
"""Behavioural tests for the transaction store and HAR ingestion."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import transactions
import har_ingest
import oracle
import route_rank
import object_plan
import flow_infer
import race_infer
import invariant


class Resp:
    def __init__(self, status, obj):
        self.status_code = status
        self._obj = obj
        self.headers = {"Content-Type": "application/json"}
        self.text = json.dumps(obj)

    def json(self):
        return self._obj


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

    owner = Resp(200, {"id": 1, "email": "a@example.test",
                       "updatedAt": "2026-12-11T00:00:00Z"})
    tester_same = Resp(200, {"id": 1, "email": "a@example.test",
                             "updatedAt": "2026-12-11T01:00:00Z"})
    anon_denied = Resp(401, {"error": "denied"})
    results.append(check("oracle BOLA after volatile normalisation",
                         oracle.compare(owner, tester_same, anon_denied)["kind"]
                         == "bola"))
    results.append(check("oracle candidate with sensitive fields",
                         oracle.compare(
                             owner, Resp(200, {"id": 2, "email": "b@x.test"}),
                             anon_denied)["kind"] == "candidate"))
    results.append(check("oracle unauthenticated access",
                         oracle.compare(owner, anon_denied,
                                        tester_same)["kind"] == "unauth"))
    results.append(check("oracle public non-sensitive data",
                         oracle.compare(
                             Resp(200, {"ok": True}), anon_denied,
                             Resp(200, {"ok": True}))["kind"] == "public"))
    results.append(check("oracle no owner baseline",
                         oracle.compare(anon_denied, tester_same,
                                        anon_denied)["kind"] == "none"))

    ranked = route_rank.rank([
        {"method": "GET", "path": "/main.js"},
        {"method": "GET", "path": "/"},
        {"method": "GET", "path": "/api/config"},
        {"method": "GET", "path": "/api/orders/42", "params": ["expand"],
         "object_hint": True, "source": "runtime"},
        {"method": "POST", "path": "/api/orders", "params": [],
         "state_changing": True, "source": "har"},
    ])
    paths = [r["path"] for r in ranked]
    results.append(check("ranking excludes static assets",
                         "/main.js" not in paths))
    results.append(check("ranking puts object route first",
                         paths[0] == "/api/orders/42"))
    results.append(check("ranking keeps state-changing route",
                         "/api/orders" in paths))

    db3 = Path(d) / "plan.db"
    store3 = transactions.Store(db3)
    store3.record(
        "POST", "https://app.test/api/orders", 201,
        request_headers={"Content-Type": "application/json"},
        request_body='{"sku":"TEST","qty":1}',
        response_body='{"id":7,"status":"new"}', source="har")
    store3.record(
        "POST", "https://app.test/api/login", 200,
        request_body='{"email":"a","password":"b"}',
        response_body='{"token":"t"}', source="har")
    store3.add_routes([
        {"method": "GET", "path": "/api/orders/42", "params": []},
        {"method": "GET", "path": "/api/login", "params": []},
    ])
    plan = object_plan.build_plan(store3)
    results.append(check("object plan finds create/read pair",
                         plan is not None and
                         plan["create"]["path"] == "/api/orders"))
    results.append(check("object plan templates the read path",
                         plan is not None and
                         plan["read"]["path"] == "/api/orders/{id}"))
    results.append(check("object plan extracts id_path",
                         plan is not None and plan["create"]["id_path"] == "id"))
    results.append(check("object plan stays inert",
                         plan is not None and not plan["confirm"] and
                         not plan["allow_state_change"]))
    store3.close()

    db4 = Path(d) / "flow.db"
    store4 = transactions.Store(db4)
    store4.record("GET", "https://app.test/api/orders/42", 200,
                  response_body='{"id":42}', source="har", identity="owner")
    store4.record("GET", "https://app.test/api/orders/42/items", 200,
                  response_body='{"items":[]}', source="har", identity="owner")
    flows = flow_infer.build_flows(store4)
    results.append(check("flow inference finds a sequence",
                         bool(flows) and len(flows[0]["steps"]) == 2))
    results.append(check("flow inference substitutes response id",
                         bool(flows) and
                         flows[0]["steps"][1]["path"] ==
                         "/api/orders/{id}/items"))
    results.append(check("flow inference extracts the id",
                         bool(flows) and
                         flows[0]["steps"][0].get("extract", {}).get("id") == "id"))
    store4.close()

    db5 = Path(d) / "race.db"
    store5 = transactions.Store(db5)
    store5.record("POST", "https://app.test/rest/basket/6/checkout", 200,
                  request_body='{"orderDetails":{"paymentId":1}}',
                  response_body='{"orderConfirmation":"x"}', source="har",
                  identity="owner")
    store5.record("POST", "https://app.test/rest/user/login", 200,
                  request_body='{"email":"a","password":"b"}',
                  response_body='{"token":"t"}', source="har")
    store5.add_routes([
        {"method": "GET", "path": "/rest/order-history", "params": []},
        {"method": "GET", "path": "/rest/user/security-question",
         "params": ["email"]},
    ])
    plans = race_infer.build_plans(store5)
    plan = plans[0] if plans else {}
    req = (plan.get("requests") or [{}])[0]
    results.append(check("race inference finds checkout",
                         plan.get("allow_state_change") is False and
                         req.get("path") == "/rest/basket/6/checkout"))
    results.append(check("race inference sets one success",
                         req.get("expect_successes") == 1))
    results.append(check("race inference pairs order history",
                         (req.get("read") or {}).get("path") ==
                         "/rest/order-history"))
    results.append(check("race inference drafts delta invariant",
                         any(i.get("op") == "delta" and i.get("path") == "data"
                             for i in (req.get("invariants") or []))))
    results.append(check("invariant delta uses baseline length",
                         invariant.evaluate(
                             {"data": [1, 2]},
                             [{"op": "delta", "path": "data", "value": 1}],
                             baseline={"body": {"data": [1]}})[0]["ok"]))
    store5.close()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
