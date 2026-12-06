#!/usr/bin/env python3
"""Behavioural tests for the deeper cache-poisoning probes."""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import modules.cache_poison as C


class Handler(BaseHTTPRequestHandler):
    cache = {}

    def _send(self, body, status=200, content_type="text/html", cache=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if cache:
            self.send_header("X-Cache", cache)
            self.send_header("Age", "30")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path
        if path.startswith("/baseline"):
            return self._send("baseline", cache="HIT")
        if path.startswith("/poison"):
            forwarded = self.headers.get("X-Forwarded-Host")
            if forwarded:
                self.cache[path.split("?")[0]] = f"poisoned {forwarded}"
            body = self.cache.get(path.split("?")[0], "clean")
            return self._send(body, cache="HIT")
        if path.startswith("/reflect"):
            host = self.headers.get("X-Forwarded-Host", "clean")
            return self._send(f"<a href='https://{host}/'>x</a>")
        if (path.startswith("/account/") or path.startswith("/api/user/")) and \
                ("/..%2fstatic/app.js" in path or "/..;/static/app.js" in path):
            return self._send('{"email":"a@example.test","user":"x"}',
                              content_type="application/javascript",
                              cache="HIT")
        return self._send("clean")

    def log_message(self, *args):
        pass


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    session = C._session()

    C.FINDINGS.clear()
    C._SEEN.clear()
    baseline = C.cache_baseline(base + "/baseline", session)
    check("cache baseline detects HIT",
          baseline and baseline["state"] == "HIT" and
          any("Cacheable response" in f["title"] for f in C.FINDINGS))

    C.FINDINGS.clear()
    C._SEEN.clear()
    C.canary_header_sweep(base + "/poison", session)
    check("unkeyed header poisoning confirmed",
          any("Cache poisoning via" in f["title"] for f in C.FINDINGS))

    C.FINDINGS.clear()
    C._SEEN.clear()
    C.host_header_reflection(base + "/reflect", session)
    check("host header reflection detected",
          any("Host-header reflection" in f["title"] for f in C.FINDINGS))

    C.FINDINGS.clear()
    C._SEEN.clear()
    C.cache_deception(base, session)
    check("cache deception static sensitive body",
          any("Cache deception" in f["title"] for f in C.FINDINGS))

    C.FINDINGS.clear()
    C._SEEN.clear()
    C.canary_header_sweep(base + "/clean", session)
    C.host_header_reflection(base + "/clean", session)
    C.cache_deception(base + "/clean", session)
    check("clean target produces no cache findings", not C.FINDINGS)

    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
