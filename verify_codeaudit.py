#!/usr/bin/env python3
"""Behavioural tests for codeaudit adaptations in src_audit.py."""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import src_audit as S  # noqa: E402


APP_PY = '''\
from flask import Flask, request, redirect, render_template_string
import requests, jwt
app = Flask(__name__)

@app.get("/fetch")
def fetch():
    return requests.get(request.args["url"]).text

@app.route("/go")
def go():
    return redirect(request.args["next"])

@app.post("/token")
def token():
    return jwt.decode(request.json["token"], options={"verify_signature": False},
                      verify=False)

@app.get("/hello")
def hello():
    return render_template_string("<h1>" + request.args["name"] + "</h1>")

def search(request):
    cursor.execute(f"SELECT * FROM users WHERE name = '{request.args['q']}'")
    app.run(debug=True)
'''

APP_JS = '''\
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
app.set('trust proxy', true);
app.get('/proxy', async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});
app.get('/out', (req, res) => res.redirect(req.query.next));
app.get('/token', (req, res) => jwt.decode(req.headers.authorization));
function guarded(req, res, next) { requireAuth(req); escapeHtml(req.body.x); }
'''

NGINX = '''\
server {
  proxy_set_header X-Forwarded-Host $http_host;
  add_header Access-Control-Allow-Origin *;
  add_header Access-Control-Allow-Credentials true;
}
'''

TEST_PY = '''\
import requests
@app.get("/test")
def test_ssrf(request):
    return requests.get(request.args["url"])
'''


def main():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "app.py").write_text(APP_PY)
        (d / "app.js").write_text(APP_JS)
        (d / "nginx.conf").write_text(NGINX)
        tests = d / "tests"
        tests.mkdir()
        (tests / "test_api.py").write_text(TEST_PY)
        docs = d / "docs"
        docs.mkdir()
        (docs / "example.py").write_text(TEST_PY)

        findings = S.scan(str(d))
        titles = [f["title"] for f in findings]
        files = {os.path.basename(f["file"]) for f in findings}
        checks = [
            any("Python HTTP client target" in t for t in titles),
            any("Redirect target built from request input" in t for t in titles),
            any("signature verification disabled" in t for t in titles),
            any("template built from a string" in t for t in titles),
            any("SQL execution uses an f-string" in t for t in titles),
            any("debug enabled" in t for t in titles),
            any("HTTP client target built" in t for t in titles),
            any("JWT decoded without" in t for t in titles),
            any("trust proxy" in t for t in titles),
            any("CORS allows any origin" in t for t in titles),
            any("client-controlled Host" in t for t in titles),
            "test_api.py" not in files and "example.py" not in files,
            all(f.get("proof_basis") == "static-analysis-unexecuted"
                and f.get("confidence") == "candidate" for f in findings),
        ]
        ok = all(checks)
        print(f"[{'PASS' if ok else 'FAIL'}] codeaudit sink rules: "
              f"{len(findings)} findings; checks={checks}")
        if not ok:
            print(titles)

        inv = S.inventory(str(d))
        eps = {(e["file"], e["method"], e["path"]) for e in inv["entrypoints"]}
        sources = {s["source"] for s in inv["input_sources"]}
        defense_kinds = {x["kind"] for x in inv["defense_catalog"]}
        inv_ok = (("app.py", "GET", "/fetch") in eps
                  and ("app.py", "POST", "/token") in eps
                  and ("app.js", "GET", "/proxy") in eps
                  and "request.args" in sources
                  and "req.query" in sources
                  and {"auth", "sanitize"} <= defense_kinds
                  and all(not e["file"].startswith("tests/")
                          for e in inv["entrypoints"]))
        print(f"[{'PASS' if inv_ok else 'FAIL'}] input inventory + defense "
              f"catalog: {len(inv['entrypoints'])} routes, "
              f"{len(inv['defense_catalog'])} defenses")
        if not inv_ok:
            print(inv)

        inv_tests = S.inventory(str(d), include_nonproduction=True)
        include_ok = any(e["file"].startswith("tests/")
                         for e in inv_tests["entrypoints"])
        print(f"[{'PASS' if include_ok else 'FAIL'}] --include-nonproduction "
              f"includes test files")

        out = d / "inv.json"
        fout = d / "findings.json"
        old_argv = sys.argv
        sys.argv = ["src_audit.py", str(d), "-o", str(fout),
                    "--inventory", str(out)]
        try:
            rc = S.main()
        finally:
            sys.argv = old_argv
        cli_ok = (rc == 0 and out.is_file() and fout.is_file()
                  and json.loads(out.read_text())["entrypoints"])
        print(f"[{'PASS' if cli_ok else 'FAIL'}] CLI findings + inventory output")

    ok = ok and inv_ok and include_ok and cli_ok
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
