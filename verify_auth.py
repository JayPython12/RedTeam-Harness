import sys, threading, socket, importlib
sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.api_auth_bypass as A
importlib.reload(A)

captured = []
A.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))


class Server:
    def __init__(self, body=b"", status="200 OK", ctype="text/html", routes=None):
        self.body = body; self.status = status; self.ctype = ctype
        self.routes = routes or {}
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0)); self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                if self._stop:
                    return
                continue
            try:
                c.settimeout(1.0)
                req = c.recv(65535).decode("latin-1", "replace")
                parts = req.split(" ")
                if len(parts) < 2:
                    continue
                path = "/" + parts[1].lstrip("/")
                body, status, ctype = self.body, self.status, self.ctype
                for prefix, (b, s, ct) in self.routes.items():
                    if path.startswith(prefix):
                        body, status, ctype = b, s, ct
                        break
                c.sendall((f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n"
                           f"Connection: close\r\n"
                           f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
            except Exception:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass


SPA_SHELL       = (b"<!doctype html><html><head>"
                   b"<link rel='preconnect' href='https://auth.privy.io'>"
                   b"<title>App</title></head><body></body></html>")
JSON_LOGIN_FAIL = b'{"error":"invalid_credentials","message":"bad password"}'
JSON_LOGIN_JWT  = b'{"access_token":"eyJhbGciOiJIUzI1NiJ9.abc.def","userId":42}'
JSON_LOGIN_OK   = b'{"id":42,"email":"a@b.c","role":"admin","is_admin":true}'


def case(name, expected_any, factory):
    global captured
    captured = []
    srv = factory()
    base = f"http://127.0.0.1:{srv.port}/"
    try:
        A.run([base], jwt_token=None)
    except Exception as e:
        print(f"  exception: {e}")
    got = len(captured)
    ok = (got > 0) if expected_any else (got == 0)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: expected_any={expected_any} got={got}")
    for sev, title, url in captured[:3]:
        print(f"    {sev}: {title}")
    return ok


results = []
# 1. SPA shell — no findings expected
results.append(case("SPA shell", False,
    lambda: Server(body=SPA_SHELL, ctype="text/html")))

# 2. Plain JSON error — no findings expected
results.append(case("plain JSON login fail", False,
    lambda: Server(body=JSON_LOGIN_FAIL, ctype="application/json")))

# 3. HTML page with a JWT hardcoded in inline JS — JS scanner should fire
JS_WITH_JWT = (b'<html><body><script>'
               b'const t = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
               b'eyJzdWIiOiIxMjM0In0.abcdef1234567890";'
               b'</script></body></html>')
results.append(case("inline JS with JWT", True,
    lambda: Server(body=JS_WITH_JWT, ctype="text/html")))

# 4. Login OK with role:admin/is_admin:true — mass assignment should fire
results.append(case("response shows role:admin", True,
    lambda: Server(body=JSON_LOGIN_OK, ctype="application/json")))


# ─────────────────────────────────────────────────────────
# Smoke test: verify no runtime NameErrors on module call paths
# ─────────────────────────────────────────────────────────
def smoke_test():
    """Check every defined constant is actually defined."""
    missing = []
    for name in ("API_KEY_PATTERNS", "PRIV_PARAMS", "OVERRIDE_HEADERS", "FINDINGS"):
        if not hasattr(A, name):
            missing.append(name)
    if missing:
        print(f"[FAIL] smoke test: missing module-level names: {missing}")
        return False
    # Direct call to scan_response_for_keys to prove it doesn't NameError
    try:
        A.scan_response_for_keys("http://x", "test-string-with-no-secrets")
    except NameError as e:
        print(f"[FAIL] smoke test: NameError in scan_response_for_keys: {e}")
        return False
    except Exception:
        pass  # other exceptions are fine (no network)
    print("[PASS] smoke test: all module constants defined, scan_response_for_keys callable")
    return True


results.insert(0, smoke_test())

print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
sys.exit(0 if all(results) else 1)
