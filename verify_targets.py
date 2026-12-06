#!/usr/bin/env python3
"""Behavioural tests for the generic target/auth manifest."""
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import targets as T


MANIFEST = """\
version: 1
engagement: test
scope: scope.yaml
defaults:
  headers:
    X-Default: one
targets:
  - name: api
    url: https://api.example.test
    auth:
      type: bearer
      token_env: API_TOKEN
    roles:
      owner:
        auth:
          type: cookie
          cookie_env: OWNER_COOKIE
      tester:
        auth:
          type: bearer
          token_env: TESTER_TOKEN
"""


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    old = {key: os.environ.get(key) for key in
           ("API_TOKEN", "OWNER_COOKIE", "TESTER_TOKEN")}
    try:
        os.environ["API_TOKEN"] = "api-token"
        os.environ["OWNER_COOKIE"] = "owner=abc"
        os.environ["TESTER_TOKEN"] = "tester-token"
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "scope.yaml").write_text(
                "engagement: test\nin_scope:\n  - 'api.example.test'\n")
            path = d / "targets.yaml"
            path.write_text(MANIFEST)
            m = T.Manifest.load(path)
            check("load/urls", m.urls() == ["https://api.example.test"])
            check("single target bearer token", m.auth_token() == "api-token")
            ids = m.identities()["identities"]
            check("role identities",
                  ids["owner"]["headers"].get("Cookie") == "owner=abc" and
                  ids["tester"]["headers"].get("Authorization") == "Bearer tester-token" and
                  ids["owner"]["headers"].get("X-Default") == "one")
            errors, warnings = m.validate()
            check("validation passes with env", not errors)
            out = d / "identities.json"
            m.write_identities(out)
            check("identities file",
                  json.loads(out.read_text())["identities"]["tester"]["headers"]
                  ["Authorization"] == "Bearer tester-token" and
                  stat.S_IMODE(out.stat().st_mode) == 0o600)

            rc = T._main(["--manifest", str(path), "--validate", "--urls", "--json"])
            check("targets CLI", rc == 0)

            del os.environ["TESTER_TOKEN"]
            errors2, _ = m.validate()
            check("missing env is an error", any("TESTER_TOKEN" in e or
                                                 "missing token" in e
                                                 for e in errors2))

            # Multiple targets with different auth modes warn.
            multi = d / "multi.yaml"
            multi.write_text(
                "version: 1\nscope: scope.yaml\ntargets:\n"
                "  - name: a\n    url: https://a.example.test\n"
                "    auth: {type: bearer, token_env: API_TOKEN}\n"
                "  - name: b\n    url: https://b.example.test\n"
                "    auth: {type: cookie, cookie_env: OWNER_COOKIE}\n")
            mm = T.Manifest.load(multi)
            errors3, warnings3 = mm.validate()
            check("multi-auth warning",
                  not errors3 and any("different auth" in w for w in warnings3))
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
