import sys, threading, socket, importlib
import requests
sys.path.insert(0, ".")
import modules.ssrf as S
importlib.reload(S)

captured = []
S.finding = lambda sev, title, url, payload, evidence="": \
    captured.append((sev, title, url, payload))


class Server:
    """Configurable HTTP server that records every request line.

    ``handler(raw_request) -> (status, content_type, body)`` lets each case
    model a real application: a parameter the app ignores (identical bytes),
    a URL fetcher (different bytes + fetched content), or an SSO gate.
    """

    def __init__(self, handler):
        self.handler = handler
        self.requests = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                if self._stop:
                    return
                continue
            try:
                c.settimeout(1.0)
                raw = c.recv(65535).decode("latin-1", "replace")
                self.requests.append(raw.split("\r\n", 1)[0])
                result = self.handler(raw)
                if len(result) == 3:
                    status, ctype, body = result
                    headers = {}
                else:
                    status, ctype, body, headers = result
                extra = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
                c.sendall((f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n"
                           f"{extra}"
                           f"Connection: close\r\n"
                           f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
            except OSError:
                pass
            finally:
                c.close()

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def run_case(name, target, expect_finding):
    captured.clear()
    S.run([target], oob_domain=None, module_timeout=30)
    got = bool(captured)
    ok = (got == expect_finding)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: "
          f"expected={expect_finding} got={got} ({len(captured)} findings)")
    return ok


def ignored(raw):
    # Byte-identical response no matter what the query string is.
    return "200 OK", "text/html", b"<html><body>static shell</body></html>"


def fetcher(raw):
    # Models an app that fetches URL-valued params. The baseline (random
    # token) fails, the probe (example.com) succeeds, so the param is live.
    if "file:///etc/passwd" in raw or "file%3A%2F%2F%2Fetc%2Fpasswd" in raw:
        return "200 OK", "text/plain", \
            b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin/nologin"
    if "169.254.169.254" in raw:
        return "200 OK", "text/plain", \
            b'{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"x"}'
    if "8545" in raw or "jsonrpc" in raw:
        return "200 OK", "application/json", \
            b'{"jsonrpc":"2.0","id":1,"result":"0x1234"}'
    if "example.com" in raw:
        return "200 OK", "text/html", b"<html>fetched example.com</html>"
    return "200 OK", "text/html", b"<html>fetch failed: invalid url</html>"


def sso(raw):
    loc = "/realms/staging-realm/protocol/openid-connect/auth"
    return "302 Found", "text/html", b"", {"Location": loc}


# 1. Static SPA — no parameter changes the response, so nothing is probed.
s1 = Server(ignored)
r1 = run_case("ignored params", f"http://127.0.0.1:{s1.port}/", False)
# 2 discovery requests + 2 per candidate param at most; a metadata spray
# would be far larger. Assert the module did not spray.
sprayed = any("169.254" in line or "8545" in line for line in s1.requests)
r1b = not sprayed
print(f"[{'PASS' if r1b else 'FAIL'}] ignored params: no metadata spray "
      f"({len(s1.requests)} requests)")
s1.close()

# 2. Live URL fetcher — file:// LFI must fire.
s2 = Server(fetcher)
r2 = run_case("file:// LFI", f"http://127.0.0.1:{s2.port}/", True)
s2.close()

# 3. Live URL fetcher — metadata body must fire.
s3 = Server(fetcher)
r3 = run_case("cloud metadata", f"http://127.0.0.1:{s3.port}/", True)
s3.close()

# 4. Live URL fetcher — JSON-RPC body must fire.
s4 = Server(fetcher)
r4 = run_case("jsonrpc", f"http://127.0.0.1:{s4.port}/", True)
s4.close()

# 5. SSO gate — must skip before probing.
s5 = Server(sso)
r5 = run_case("SSO gate", f"http://127.0.0.1:{s5.port}/", False)
s5.close()

# 6. Detector still fires on a controlled metadata response.
class FakeResp:
    def __init__(self, body=b"", status=200):
        self.status_code = status
        self.text = body.decode("latin-1", "replace")
        self.content = body
        self.headers = {"Content-Type": "text/plain"}

class FakeSession:
    def __init__(self, body):
        self.body = body

    def get(self, *a, **k):
        return FakeResp(self.body)

S._DEADLINE["at"] = None
S._MAX_REQUESTS["n"] = 0
captured.clear()
S.test_ssrf_param(
    "http://127.0.0.1/", "url", "http://169.254.169.254/latest/",
    FakeSession(b'{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE"}'))
r6 = bool(captured)
print(f"[{'PASS' if r6 else 'FAIL'}] detector fires on metadata content: "
      f"expected=True got={r6}")

# GCP/Azure token JSON is a credential response, not a generic access_token field.
S._DEADLINE["at"] = None
S._MAX_REQUESTS["n"] = 0
captured.clear()
S.test_ssrf_param(
    "http://127.0.0.1/", "url",
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
    FakeSession(b'{"access_token":"x","expires_in":3600,"token_type":"Bearer"}'))
r7 = bool(captured)
print(f"[{'PASS' if r7 else 'FAIL'}] detector fires on cloud token JSON: "
      f"expected=True got={r7}")

required_bypasses = {
    "http://127.0.0.1.nip.io", "http://127.0.0.1@evil.com",
    "http://[::ffff:127.0.0.1]", "http://2130706433",
}
r8 = required_bypasses <= set(S.LOCALHOST_BYPASSES)
print(f"[{'PASS' if r8 else 'FAIL'}] parser-bypass corpus present")

# Webhook SSRF: URL-bearing JSON body field returns metadata content.
aws_body = b'{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"x"}'
wh = Server(lambda raw: ("200 OK", "text/plain", aws_body))
cfg = {"confirm": True, "allow_state_change": True,
       "requests": [{"method": "POST", "path": "/", "field": "url",
                     "body": {"name": "rt"}}]}
captured.clear()
S.test_webhook_ssrf(f"http://127.0.0.1:{wh.port}", requests.Session(), cfg,
                    allow_state_change=True)
r9 = any("Webhook SSRF" in title for _sev, title, _url, _payload in captured)
print(f"[{'PASS' if r9 else 'FAIL'}] webhook SSRF JSON body leak detected")
wh.close()

wh = Server(lambda raw: ("200 OK", "text/plain", aws_body))
captured.clear()
S.test_webhook_ssrf(f"http://127.0.0.1:{wh.port}", requests.Session(), cfg,
                    allow_state_change=False)
r10 = not captured
print(f"[{'PASS' if r10 else 'FAIL'}] webhook SSRF state-change gate")
wh.close()

all_ok = all([r1, r1b, r2, r3, r4, r5, r6, r7, r8, r9, r10])
print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES")
sys.exit(0 if all_ok else 1)
