import sys, threading, socket, importlib
sys.path.insert(0, ".")
import modules.ssrf as S
importlib.reload(S)

captured = []
S.finding = lambda sev, title, url, payload, evidence="": \
    captured.append((sev, title, url, payload))

class Server:
    """Returns a fixed response for any request. Multi-shot."""
    def __init__(self, body=b"", status="200 OK", ctype="text/html"):
        self.body, self.status, self.ctype = body, status, ctype
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0)); self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c, _ = self.sock.accept()
            except OSError:
                if self._stop: return
                continue
            try:
                c.settimeout(1.0); c.recv(65535)
                c.sendall((f"HTTP/1.1 {self.status}\r\nContent-Type: {self.ctype}\r\n"
                           f"Connection: close\r\n"
                           f"Content-Length: {len(self.body)}\r\n\r\n").encode() + self.body)
            except OSError: pass
            finally: c.close()
    def close(self):
        self._stop = True
        try: self.sock.close()
        except OSError: pass

class RoutingServer:
    """Returns a routed response by request path. Multi-shot."""
    def __init__(self, routes):
        self.routes = routes
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0)); self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c, _ = self.sock.accept()
            except OSError:
                if self._stop: return
                continue
            try:
                c.settimeout(1.0)
                req = c.recv(65535).decode("latin-1", "replace")
                # match first route prefix
                parts = req.split(" ")
                if len(parts) < 2:
                    continue
                path = "/" + parts[1].lstrip("/")
                body = None; status = "404 Not Found"
                for prefix, (b, s) in self.routes.items():
                    if path.startswith(prefix):
                        body, status = b, s; break
                if body is None: body = b"not found"
                c.sendall((f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                           f"Connection: close\r\n"
                           f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
            except Exception: pass
            finally:
                try: c.close()
                except OSError: pass
    def close(self):
        self._stop = True
        try: self.sock.close()
        except OSError: pass

def run_case(name, target, expect_finding):
    captured.clear()
    try: S.run([target], oob_domain=None)
    except TypeError: S.run([target])
    got = bool(captured)
    ok = (got == expect_finding)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: expected={expect_finding} got={got} ({len(captured)} findings)")
    return ok

# 1. SPA shell — must suppress
spa = b"<html><head><meta name='x'></head><body>SPA shell</body></html>"
s = Server(body=spa); r1 = run_case("SPA shell", f"http://127.0.0.1:{s.port}/", False); s.close()

# 2. Real metadata on a routed path — must fire
aws = b'{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"x","Token":"y"}'
rs = RoutingServer({"/latest/meta-data/iam/security-credentials/": (aws, "200 OK"),
                    "/latest/meta-data/": (aws, "200 OK")})
# test_ssrf_param passes METADATA_TARGETS as the param VALUE, so the
# injected URL is base_url?param=<metadata_url>. Server can't route on that.
# We need a routing server that serves /latest/meta-data on ANY request
# whose path is that. Since base_url has no path, server gets "/". So
# this test can't be driven via base_url alone — we call the detector
# directly with a controlled session.
class FakeResp:
    def __init__(self, body=b"", status=200):
        self.status_code = status
        self.text = body.decode("latin-1", "replace")
class FakeSession:
    def __init__(self, body): self.body = body
    def get(self, *a, **k):
        return FakeResp(self.body)
# Test test_ssrf_param directly with a session that returns metadata content
captured.clear()
S.test_ssrf_param("http://127.0.0.1/", "url", "http://169.254.169.254/latest/", FakeSession(aws))
r2 = bool(captured)
print(f"[{'PASS' if r2 else 'FAIL'}] test_ssrf_param fires on real metadata content: expected=True got={r2}")
rs.close()

# 3. Plain 200 — must suppress
plain = b"<html><body>generic page, more than fifty bytes for the length check</body></html>"
s = Server(body=plain); r3 = run_case("plain 200", f"http://127.0.0.1:{s.port}/", False); s.close()

# 4. file:// LFI — must fire
lfi = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
s = Server(body=lfi); r4 = run_case("file:// LFI", f"http://127.0.0.1:{s.port}/", True); s.close()

# 5. jsonrpc — must fire
rpc = b'{"jsonrpc":"2.0","id":1,"result":"0x1234"}'
s = Server(body=rpc); r5 = run_case("jsonrpc", f"http://127.0.0.1:{s.port}/", True); s.close()

all_ok = all([r1, r2, r3, r4, r5])
print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES")
sys.exit(0 if all_ok else 1)
