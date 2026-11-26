import sys, threading, socket, importlib, re
sys.path.insert(0, ".")
import modules.ssrf as S
importlib.reload(S)

captured = []
S.finding = lambda sev, title, url, payload, evidence="": \
    captured.append((sev, title, url, payload))

class Server:
    """Returns a fixed response for any request. Multi-shot."""
    def __init__(self, status="200 OK", body=b"", ctype="text/html"):
        self.status, self.body, self.ctype = status, body, ctype
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c, _ = self.sock.accept()
            except OSError: return
            try:
                c.settimeout(1.0); c.recv(65535)
                c.sendall((f"HTTP/1.1 {self.status}\r\nContent-Type: {self.ctype}\r\n"
                           f"Content-Length: {len(self.body)}\r\n\r\n").encode() + self.body)
            except OSError: pass
            finally: c.close()
    def close(self):
        self._stop = True
        try: self.sock.close()
        except OSError: pass

def run_case(name, target, expect_finding):
    captured.clear()
    try:
        S.run([target], oob_domain=None)
    except TypeError:
        S.run([target])
    got = bool(captured)
    ok = (got == expect_finding)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: expected={expect_finding} got={got}")
    for c in captured: print("        ->", c[1])
    return ok

# 1. SPA shell with 'meta' / 'iam' substrings in HTML — must NOT fire
spa = b"<html><head><meta name='x' content='I am here'></head><body>SPA shell</body></html>"
s = Server(body=spa); p1 = run_case("SPA shell with meta/iam substrings", f"http://127.0.0.1:{s.port}/", False); s.close()

# 2. Real AWS metadata response — MUST fire (test_ssrf_param CRITICAL)
meta = b'{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"..."}'

# --- Case 2 (extended): routing server, only /metadata returns AWS content ---
class RoutingServer:
    def __init__(self, routes):
        self.routes = routes
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c, _ = self.sock.accept()
            except OSError: return
            try:
                c.settimeout(1.0)
                req = c.recv(65535).decode("latin-1", "replace")
                path = req.split(" ")[1] if " " in req else "/"
                body = self.routes.get(path, b"not found")
                status = "200 OK" if path in self.routes else "404 Not Found"
                c.sendall((f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                           f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
            except OSError: pass
            finally: c.close()
    def close(self):
        self._stop = True
        try: self.sock.close()
        except OSError: pass

# This case is done separately below after the basic cases


rs = RoutingServer({"/": spa, "/metadata": b'{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE"}'})
p2 = run_case("routed: real metadata on /metadata", f"http://127.0.0.1:{rs.port}/?url=http://localhost/latest/meta-data/", True)
rs.close()

# 3. 200 + >50 bytes with no sensitive strings — must NOT fire (localhost bypass)
plain = b"<html><body>generic page, more than fifty bytes so it passes the current length check</body></html>"
s = Server(body=plain); p3 = run_case("plain 200 page (no bypass signal)", f"http://127.0.0.1:{s.port}/", False); s.close()

# 4. Real file:// LFI in body — MUST fire (test_protocol_smuggling, unchanged)
lfi = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
s = Server(body=lfi); p4 = run_case("file:// LFI content present", f"http://127.0.0.1:{s.port}/", True); s.close()

# 5. Real jsonrpc response — MUST fire (test_defi_rpc_ssrf, narrowed)
rpc = b'{"jsonrpc":"2.0","id":1,"result":"0x1234"}'
s = Server(body=rpc); p5 = run_case("real jsonrpc response present", f"http://127.0.0.1:{s.port}/", True); s.close()

all_ok = all([p1, p3, p4, p5])
print("\nNOTE: case 2 (real metadata) needs a routing server; add in next iteration")
print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES — investigate before patching")
sys.exit(0 if all_ok else 1)
