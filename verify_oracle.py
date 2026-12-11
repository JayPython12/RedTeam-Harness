#!/usr/bin/env python3
"""Behavioural tests for the semantic access-control oracle."""
import json
import sys

sys.path.insert(0, ".")
import oracle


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
    owner = Resp(200, {"id": 1, "email": "a@example.test", "balance": 10,
                       "updatedAt": "2026-12-11T00:00:00Z",
                       "traceId": "3f0e5f4a-1111-2222-3333-444455556666"})
    same = Resp(200, {"id": 1, "email": "a@example.test", "balance": 10,
                      "updatedAt": "2026-12-11T01:00:00Z",
                      "traceId": "99999999-1111-2222-3333-444455556666"})
    denied = Resp(401, {"error": "denied"})

    results.append(check("BOLA after volatile normalisation",
                         oracle.compare(owner, same, denied)["kind"] == "bola"))
    results.append(check("candidate with sensitive fields",
                         oracle.compare(owner, Resp(200, {"id": 2,
                                                          "email": "b@x.test"}),
                                        denied)["kind"] == "candidate"))
    results.append(check("unauthenticated access",
                         oracle.compare(owner, denied, same)["kind"] == "unauth"))
    results.append(check("public non-sensitive data is not a finding",
                         oracle.compare(Resp(200, {"ok": True}), denied,
                                        Resp(200, {"ok": True}))["kind"] == "public"))
    results.append(check("no owner baseline -> none",
                         oracle.compare(denied, same, denied)["kind"] == "none"))
    results.append(check("normalize drops volatile keys",
                         "updatedAt" not in oracle.normalize(
                             {"updatedAt": "x", "id": 1})))
    results.append(check("normalize rewrites UUIDs",
                         oracle.normalize("id=11111111-1111-1111-1111-111111111111")
                         == "id=<uuid>"))
    results.append(check("sensitive detection",
                         oracle.sensitive_fields({"email": "a@b",
                                                  "balance": 4}) ==
                         {"email", "balance"}))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
