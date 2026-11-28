#!/usr/bin/env python3
"""Behavioural tests for identity.py."""
import json
import os
import sys
import tempfile

sys.path.insert(0, ".")
import identity as I  # noqa: E402


def main():
    os.environ["TEST_KEY"] = "key-123"
    os.environ["TEST_COOKIE"] = "sess-abc"

    resolved = I.resolve({"path_vars": {"key": {"env": "TEST_KEY"}},
                          "cookies": {"session": {"env": "TEST_COOKIE"}}})
    ok_env = (resolved["path_vars"]["key"] == "key-123"
              and resolved["cookies"]["session"] == "sess-abc")

    ident = {"headers": {"Authorization": "Bearer t"},
             "cookies": {"session": "s", "tenant": "1"},
             "path_vars": {"key": "k"},
             "query": {"tenant": "7"},
             "body_vars": {"project": "p1"}}
    h = I.headers(ident)
    ok_headers = (h.get("Authorization") == "Bearer t"
                  and h.get("Cookie") == "session=s; tenant=1")
    ok_cookie_str = I.headers({"cookies": "a=1; b=2"}).get("Cookie") == "a=1; b=2"
    ok_path = I.path("/v2/{key}/nft", ident) == "/v2/k/nft"
    ok_query = I.query({"q": "x"}, ident) == {"q": "x", "tenant": "7"}
    b = I.body({"project": "{project}", "n": 1, "nested": ["{project}"]}, ident)
    ok_body = b == {"project": "p1", "n": 1, "nested": ["p1"]}
    ok_unresolved = (I.unresolved("/v2/{key}/x") is True
                     and I.unresolved("/v2/k/x") is False)

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump({"identities": {"owner": {"path_vars": {"key": {"env": "TEST_KEY"}}}}}, fh)
        path = fh.name
    loaded = I.identities(path)
    ok_load = loaded["owner"]["path_vars"]["key"] == "key-123"

    checks = {
        "env resolution": ok_env,
        "header + cookie merge": ok_headers,
        "cookie string": ok_cookie_str,
        "path substitution": ok_path,
        "query merge": ok_query,
        "body substitution": ok_body,
        "unresolved detection": ok_unresolved,
        "load + resolve": ok_load,
    }
    for name, val in checks.items():
        print(f"  [{'ok' if val else 'FAIL'}] {name}")
    ok = all(checks.values())
    print(f"[{'PASS' if ok else 'FAIL'}] identity contract")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
