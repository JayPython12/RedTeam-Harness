#!/usr/bin/env python3
"""Behavioural suite for modules/wordpress.py (black-box, no auth differential)."""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import wordpress as W  # noqa: E402

HITS = {"admin-ajax": 0}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        query = urlparse(self.path).query
        if "admin-ajax" in path:
            HITS["admin-ajax"] += 1
        if path == "/" and "author=1" in query:
            self._send(302, "", headers={"Location": "/author/admin/"})
        elif path == "/":
            self._send(200, """<html><head>
<meta name="generator" content="WordPress 6.5.3">
<script src="/wp-content/plugins/contact-form-x/js/app.js"></script>
<link href="/wp-content/themes/twentytwenty/style.css">
</head><body>site</body></html>""")
        elif path == "/wp-content/plugins/contact-form-x/readme.txt":
            self._send(200, "=== Contact Form X ===\nStable tag: 1.2.3\n", "text/plain")
        elif path == "/wp-content/plugins/contact-form-x/js/app.js":
            self._send(200, "/* no plugin refs */", "application/javascript")
        elif path == "/wp-json/":
            self._send(200, json.dumps({"namespaces": ["wp/v2"],
                                        "routes": {"/wp/v2/users": {}}}),
                       "application/json")
        elif path == "/wp-json/wp/v2/users":
            self._send(200, json.dumps([{"id": 1, "slug": "admin", "name": "admin"}]),
                       "application/json")
        elif path == "/wp-json/wp/v2/settings":
            self._send(200, json.dumps({"title": "x", "users_can_register": 1}),
                       "application/json")
        elif path == "/wp-json/wp/v2/plugins":
            self._send(200, json.dumps([{"plugin": "contact-form-x/contact-form-x"}]),
                       "application/json")
        elif path == "/wp-content/debug.log":
            self._send(200, "PHP Warning: Undefined array key in /var/www/x.php",
                       "text/plain")
        elif path == "/wp-config.php.bak":
            self._send(200, "define('DB_PASSWORD','secret'); $table_prefix='wp_';",
                       "text/plain")
        elif path == "/wp-content/uploads/":
            self._send(200, "<h1>Index of /wp-content/uploads</h1>")
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        if urlparse(self.path).path == "/xmlrpc.php":
            body = """<?xml version="1.0"?><methodResponse><params><param><value>
<array><data><value><string>wp.getUsersBlogs</string></value>
<value><string>system.multicall</string></value></data></array>
</value></param></params></methodResponse>"""
            self._send(200, body, "text/xml")
        else:
            self._send(404, "not found", "text/plain")


def run_case(name, handler_cls, expect):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        W.FINDINGS.clear()
        W._SEEN.clear()
        HITS["admin-ajax"] = 0
        W.run([f"http://127.0.0.1:{srv.server_address[1]}"])
        titles = [f["title"] for f in W.FINDINGS]
        ok = expect(titles)
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(titles)} findings")
        if not ok:
            print("   got:", titles)
        return ok
    finally:
        srv.shutdown()


def wp_case(titles):
    want = [
        "WordPress detected",
        "Plugin readme exposed: contact-form-x",
        "REST API user enumeration",
        "REST settings readable without auth",
        "REST plugin management readable without auth",
        "XML-RPC enabled",
        "WordPress debug.log exposed",
        "wp-config backup exposed: /wp-config.php.bak",
        "Directory listing enabled: /wp-content/uploads/",
        "Author enumeration via ?author=1",
    ]
    return all(any(w in t for t in titles) for w in want) and HITS["admin-ajax"] == 0


class NotWP(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"<html><body>hello</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    results = [
        run_case("WordPress + plugin + leaky surfaces", Handler, wp_case),
        run_case("non-WordPress site -> no findings", NotWP, lambda t: len(t) == 0),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
