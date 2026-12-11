#!/usr/bin/env python3
"""Behavioural tests for modules/baas_anon.py."""
import importlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.baas_anon as B  # noqa: E402
importlib.reload(B)

captured = []
B.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

MODE = "sensitive"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/rest/v1/":
            self._send(200, {"definitions": {
                "profiles": {"properties": {}},
                "products": {"properties": {}},
            }})
            return
        if not self.headers.get("apikey"):
            self._send(401, {"message": "no key"})
            return
        if path == "/rest/v1/profiles":
            if MODE == "sensitive":
                self._send(200, [{"id": 1, "email": "a@example.test",
                                  "phone": "+10000000000"}])
            elif MODE == "denied":
                self._send(401, {"message": "denied"})
            else:
                self._send(200, [])
            return
        if path == "/rest/v1/products":
            self._send(200, [{"id": 1, "name": "Widget", "price": 10}])
            return
        self._send(404, {"error": "not found"})


def serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def main():
    global MODE
    import requests
    session = requests.Session()
    srv, base = serve()
    results = []
    try:
        captured.clear()
        MODE = "sensitive"
        B.check_supabase(session, base, "anon-key")
        results.append(bool(captured) and captured[0][0] == "HIGH")
        print(f"[{'PASS' if results[-1] else 'FAIL'}] "
              f"Supabase public table with PII -> HIGH: {captured[:1]}")

        captured.clear()
        MODE = "empty"
        B.check_supabase(session, base, "anon-key")
        ok = not captured
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] empty/non-sensitive rows -> no finding")

        captured.clear()
        MODE = "denied"
        B.check_supabase(session, base, "anon-key")
        ok = not captured
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] denied table -> no finding")

        key = "AIza" + "A" * 35
        texts = [
            '<script>const firebaseConfig={apiKey:"%s",'
            'projectId:"demo-project"};</script>' % key,
            'const url="https://abcd.supabase.co";'
            'const anon="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
            'eyJyb2xlIjoiYW5vbiJ9.c2ln";',
        ]
        firebase, urls, keys = B.extract_config(texts)
        ok = (firebase.get("projectId") == "demo-project"
              and firebase.get("apiKey") == key
              and urls == ["https://abcd.supabase.co"]
              and len(keys) == 1)
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] Firebase/Supabase config extraction")
    finally:
        srv.shutdown()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
