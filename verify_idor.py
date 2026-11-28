import sys, threading, socket, importlib, re
sys.path.insert(0, ".")
import modules.idor as I
importlib.reload(I)

captured = []
I.finding = lambda sev, title, url, detail, evidence="": \
    captured.append((sev, title, url, detail))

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

class RoutingServer:
    """Routes by query string: exact match on ?param=value."""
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
            except OSError: return
            try:
                c.settimeout(1.0)
                req = c.recv(65535).decode("latin-1", "replace")
                line = req.split("\r\n")[0]
                path = line.split(" ")[1] if " " in line else "/"
                body, status = self.routes.get(path, (b'{"error":"not found"}', "404 Not Found"))
                c.sendall((f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                           f"Connection: close\r\n"
                           f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
            except OSError: pass
            finally: c.close()
    def close(self):
        self._stop = True
        try: self.sock.close()
        except OSError: pass

def run_case(name, target, expect_finding, min_findings=None):
    captured.clear()
    try: I.run([target], auth_token=None)
    except TypeError: I.run([target])
    got = bool(captured)
    ok = (got == expect_finding)
    if min_findings is not None and ok:
        ok = len(captured) >= min_findings
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: expected={expect_finding} got={got} ({len(captured)} findings)")
    return ok

# 1. SPA shell — must suppress (was the sweep's ~40 false positives)
spa = b'<!doctype html><html><head><link rel="preconnect" href="https://auth.privy.io"></head><body>SPA</body></html>'
s = Server(body=spa)
p1 = run_case("SPA shell (sweep false positive)", f"http://127.0.0.1:{s.port}/", False)
s.close()

# 2. Plain 200 JSON — must suppress (identical response to injected + control)
s = Server(body=b'{"ok":true,"data":[]}', ctype="application/json")
p2 = run_case("identical 200 JSON", f"http://127.0.0.1:{s.port}/", False)
s.close()

# 3. Real IDOR: ?user_id=2 returns user object, control ?user_id=99999999 returns 404
#    Note: test_param_idor iterates COMMON_ID_PARAMS and test_range(own_id-2 .. own_id+5).
#    With own_id=1, that's ids -1..6 (excluding 1). We only route id=2.
rs = RoutingServer({
    "/?user_id=2": (b'{"id":2,"email":"alice@example.com","balance":"1234.56","ssn":"123-45-6789"}', "200 OK"),
    # every other URL including ?user_id=99999999 -> 404 from default
})
p3 = run_case("real IDOR: user_id=2 served, 99999999 404", f"http://127.0.0.1:{rs.port}/", True, min_findings=1)
rs.close()

# 4. Multiple real IDs, distinct data — expect exactly 2 findings
rs2 = RoutingServer({
    "/?user_id=2": (b'{"id":2,"email":"alice@example.com"}', "200 OK"),
    "/?user_id=3": (b'{"id":3,"email":"bob@example.com"}', "200 OK"),
})
captured.clear()
try: I.run([f"http://127.0.0.1:{rs2.port}/"], auth_token=None)
except TypeError: I.run([f"http://127.0.0.1:{rs2.port}/"])
n = len(captured)
ok = (n == 2)
print(f"[{'PASS' if ok else 'FAIL'}] multiple real ids: expected exactly 2, got {n}")
rs2.close()

all_ok = all([p1, p2, p3, ok])
print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES")
sys.exit(0 if all_ok else 1)
