import sys, threading, socket, importlib
sys.path.insert(0, ".")
import modules.injection as I
importlib.reload(I)

captured = []
I.finding = lambda sev, title, url, payload, evidence="": \
    captured.append((sev, title, url, payload))

class Server:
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
            except OSError: return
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

def run_case(name, body, expect_finding, target=None, query=None):
    captured.clear()
    s = Server(body=body)
    try:
        url = target or f"http://127.0.0.1:{s.port}/"
        if query:
            url += f"?{query}"
        try: I.run([url], auth_token=None, oob_domain=None, test_xxe_upload=False)
        except TypeError: I.run([url])
    finally:
        s.close()
    got = bool(captured)
    ok = (got == expect_finding)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: expected={expect_finding} got={got} ({len(captured)} findings)")
    for c in captured[:3]:
        print("        ->", c[1])
    return ok

# 1. SPA shell (typical SPA response) — must suppress
spa = b'<!doctype html><html><head><meta name="viewport"><link rel="preconnect" href="https://auth.privy.io"></head><body>Loading...</body></html>'
p1 = run_case("SPA shell (no reflected payload)", spa, False)

# 2. SPA that reflects a query param (simulates an SPA's ?q= handling) — must suppress
#    Note: the Server class doesn't inspect the request, so it always returns the same body.
#    This case tests: SPA shell body contains NO payload reflection; detector must not fire on it.
#    A real reflection test needs a routing server.

# 3. Real XSS reflection — must fire
xss = b'<html><body>You searched for: <script>alert(1)</script></body></html>'
p3 = run_case("real XSS reflection in body", xss, True, query="q=test")

# 4. Real SSTI ({{7*7}} -> 49 in body) — must fire
ssti = b'<html><body>Result: 49</body></html>'
p4 = run_case("real SSTI result in body", ssti, True, query="q=test")

# 5. File with root:/bin content — must fire (path traversal / LFI)
lfi = b'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:/usr/sbin:/usr/sbin/nologin'
p5 = run_case("real /etc/passwd content", lfi, True)

all_ok = all([p1, p3, p4, p5])
print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES")
sys.exit(0 if all_ok else 1)
