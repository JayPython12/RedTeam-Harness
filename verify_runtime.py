#!/usr/bin/env python3
"""Behavioural tests for runtime_harvest.py (Playwright SPA capture)."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import runtime_harvest as R  # noqa: E402
import scope as S  # noqa: E402

HITS = {"third": 0}


def unit():
    checks = [
        R.route_from_request("api.test", "GET", "https://api.test/v1/items?x=1",
                             None, "fetch")["params"] == ["x"],
        R.route_from_request("api.test", "POST", "https://api.test/v1/items",
                             '{"name":"a","qty":2}', "fetch")["transport"] == "json",
        R.route_from_request("api.test", "POST", "https://api.test/login",
                             "user=a&pass=b", "xhr")["params"] == ["pass", "user"],
        R.route_from_request("api.test", "GET",
                             "https://api.test/a.png", None, "fetch") is None,
        R.route_from_request("api.test", "GET",
                             "https://other.test/api/x", None, "fetch") is None,
        R.route_from_request("api.test", "GET",
                             "https://api.test/assets/i18n/en.json", None, "fetch") is None,
    ]
    ok = all(checks)
    print(f"[{'PASS' if ok else 'FAIL'}] route conversion: {checks}")
    return ok


PAGE = b"""<!doctype html><html><body>
<script>
fetch('/api/runtime?x=1');
fetch('/api/post',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({a:1,b:'x'})});
</script>
<img src="__THIRD__">
</body></html>"""


class App(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/":
            body = PAGE.replace(b"__THIRD__", f"http://127.0.0.1:{HITS['port']}/third.png".encode())
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"{}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


class Third(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        HITS["third"] += 1
        self.send_response(200)
        self.send_header("Content-Type", "image/png")
        self.send_header("Content-Length", "1")
        self.end_headers()
        self.wfile.write(b"x")


def browser_case():
    if not os.path.exists(os.environ.get("CHROME_PATH", "/usr/bin/google-chrome")):
        print("[SKIP] browser case: Chrome not found")
        return True
    app = ThreadingHTTPServer(("127.0.0.1", 0), App)
    third = ThreadingHTTPServer(("127.0.0.1", 0), Third)
    HITS["port"] = third.server_address[1]
    for srv in (app, third):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{app.server_address[1]}"
    sc = S.Scope(in_scope=[f"127.0.0.1:{app.server_address[1]}"])
    try:
        routes = R.harvest(base, scope=sc, settle_ms=1200)
    finally:
        app.shutdown()
        third.shutdown()
    rmap = {(r["method"], r["path"]): r for r in routes}
    ok = (
        ("GET", "/api/runtime") in rmap
        and rmap[("GET", "/api/runtime")]["params"] == ["x"]
        and ("POST", "/api/post") in rmap
        and {"a", "b"} <= set(rmap[("POST", "/api/post")]["params"])
        and HITS["third"] == 0
    )
    print(f"[{'PASS' if ok else 'FAIL'}] runtime capture: routes={len(routes)} "
          f"third_party_hits={HITS['third']}")
    return ok


def main():
    results = [unit(), browser_case()]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
