#!/usr/bin/env python3
"""Behavioural tests for corpus normalization and cross-identity inventory."""
import base64
import json
import sys

sys.path.insert(0, ".")
import corpus
import findings


def _jwt(claims):
    def part(value):
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return f"{part({'alg': 'none'})}.{part(claims)}.sig"


def tx(identifier, identity, method, url, body=None, headers=None):
    return {
        "id": identifier,
        "identity": identity,
        "request": {"method": method, "url": url, "body": body,
                    "headers": headers or {}},
        "response": {"status": 200},
    }


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    check("uuid folding",
          corpus.normalize_path("/a/550e8400-e29b-41d4-a716-446655440000/x")
          == "/a/{uuid}/x")
    check("numeric folding", corpus.normalize_path("/users/42") == "/users/{id}")
    check("version kept", corpus.normalize_path("/api/v1/items/123")
          == "/api/v1/items/{id}")
    check("hex folding",
          corpus.normalize_path("/blob/deadbeef1234") == "/blob/{hex}")
    check("query stripped", corpus.normalize_path("/x/7?a=1") == "/x/{id}")
    check("endpoint key",
          corpus.endpoint_key("get", "https://h.test/users/42?x=1")
          == "GET h.test/users/{id}")

    nested = tx("t1", "owner", "POST", "https://h.test/orders?coupon=X",
                body=json.dumps({"order": {"id": 9},
                                 "items": [{"productId": 5}]}),
                headers={"Content-Type": "application/json"})
    params = corpus.flatten_params(nested)
    check("query parsed", params["query"] == {"coupon": "X"})
    check("json dotpaths",
          params["body"].get("order.id") == "9" and
          params["body"].get("items.0.productId") == "5")

    who = corpus.subjects(nested)
    check("path object", "orders:9" not in who["objects"] and
          "orders:1" not in who["objects"])
    check("body objects",
          "id:9" in who["objects"] and "productId:5" in who["objects"])
    check("function key", who["function"] == "POST h.test/orders")

    gql = tx("g2", "admin", "POST", "https://h.test/graphql",
             body=json.dumps({"query": "mutation UpdateOrder($id: ID!) { updateOrder(id: $id) { id } }",
                              "variables": {"id": "42"}}),
             headers={"Content-Type": "application/json"})
    gql_subjects = corpus.subjects(gql)
    check("graphql function", gql_subjects["function"].endswith("#UpdateOrder") and
          "id:42" in gql_subjects["objects"])

    jwt_tx = tx("t3", None, "GET", "https://h.test/me",
                headers={"Authorization": f"Bearer {_jwt({'role': 'admin'})}"})
    check("jwt role", corpus.subjects(jwt_tx)["role"] == "role=admin")

    owner = tx("t4", "owner", "GET", "https://h.test/invoices/7")
    tester = tx("t5", "tester", "GET", "https://h.test/invoices/7")
    other = tx("t6", "tester", "GET", "https://h.test/invoices/8")
    inv = corpus.inventory([owner, tester, other])
    check("cross-role object", inv["cross_role_objects"].get("invoices:7") ==
          ["owner", "tester"])
    check("same value is one object",
          inv["objects"].get("invoices:7", {}).get("transactions") == ["t4", "t5"])
    check("cross-role function",
          "GET h.test/invoices/{id}" in inv["cross_role_functions"])

    hits = corpus.value_occurrences([owner, tester], "7")
    check("value pivot", {h["transaction"] for h in hits} >= {"t4", "t5"} and
          all("url" in h["fields"] for h in hits))

    untested = corpus.untested_endpoints(
        [owner], ["GET https://h.test/invoices/7", "GET https://h.test/admin"])
    check("untested endpoints", untested == ["GET h.test/admin"])

    f1 = findings.normalize({"module": "idor", "title": "IDOR: object access",
                             "url": "https://h.test/orders/1", "param": "id"})
    f2 = findings.normalize({"module": "idor", "title": "IDOR: object access",
                             "url": "https://h.test/orders/2", "param": "id"})
    check("id-like paths dedupe to one fingerprint",
          f1["fingerprint"] == f2["fingerprint"])
    check("endpoint recorded", f1["endpoint"] == "GET h.test/orders/{id}")

    merged = findings.finalize([
        {"module": "idor", "title": "IDOR: object access",
         "url": "https://h.test/orders/1", "param": "id", "identity": "owner"},
        {"module": "idor", "title": "IDOR: object access",
         "url": "https://h.test/orders/1", "param": "id", "identity": "tester"},
    ])
    check("identities merged", len(merged) == 1 and
          sorted(merged[0]["identities"]) == ["owner", "tester"])

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
