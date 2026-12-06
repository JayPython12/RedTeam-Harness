#!/usr/bin/env python3
"""Behavioural tests for Next.js middleware/image/action surface probes."""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import modules.nextjs_rce as N

ACTION_ID = "a" * 40


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, status=200, content_type="text/html"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/admin":
            if (self.headers.get("x-middleware-subrequest") or "").startswith("middleware:"):
                return self._send("<h1>Admin</h1>")
            return self._send("Forbidden", 403)
        if path == "/":
            if (self.headers.get("RSC") or "").lower() == "1":
                return self._send("rsc-data", content_type="text/x-component")
            return self._send(
                "<html><script>__NEXT_DATA__</script>"
                f"<script src='/_next/static/app.js'></script>"
                f"<span>{ACTION_ID}</span></html>")
        if path == "/_next/static/app.js":
            return self._send(
                f'createServerReference("{ACTION_ID}")',
                content_type="application/javascript")
        if path == "/_next/image":
            if "127.0.0.1" in self.path or "169.254" in self.path:
                return self._send("ami-id\ninstance-id", content_type="text/plain")
            return self._send("bad image", 400)
        if path == "/api/version":
            return self._send('{"next":"15.2.3"}', content_type="application/json")
        return self._send("not found", 404)

    def do_POST(self):
        if (self.headers.get("Next-Action") or "") == ACTION_ID:
            return self._send("action-result", content_type="text/x-component")
        return self._send("no action", 404)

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
    session = N._session()

    info = N.detect_nextjs(base, session)
    check("detect next.js + action id",
          info["is_next"] and ACTION_ID in info["action_ids"])
    check("version hint", N.version_hint(base, session) == "15.2.3")

    N.FINDINGS.clear()
    N._SEEN.clear()
    N.middleware_bypass(base, session)
    check("middleware bypass detected",
          any("CVE-2025-29927" in f["title"] for f in N.FINDINGS))

    N.FINDINGS.clear()
    N._SEEN.clear()
    N.image_optimizer_ssrf(base, session)
    check("image optimizer SSRF detected",
          any("image optimizer" in f["title"] for f in N.FINDINGS))

    N.FINDINGS.clear()
    N._SEEN.clear()
    N.server_action_surface(base, info, session)
    check("server action surface detected",
          any("Server Action" in f["title"] for f in N.FINDINGS))

    N.FINDINGS.clear()
    N._SEEN.clear()
    N.rsc_surface(base, session)
    check("RSC surface detected",
          any("RSC endpoint" in f["title"] for f in N.FINDINGS))

    N.FINDINGS.clear()
    N._SEEN.clear()
    N.middleware_bypass(base + "/clean", session)
    N.image_optimizer_ssrf(base + "/clean", session)
    check("clean base produces no middleware/image findings", not N.FINDINGS)

    srv.shutdown()
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
