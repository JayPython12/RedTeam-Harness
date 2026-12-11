import sys, threading, socket, importlib, re
sys.path.insert(0, ".")
import modules.injection as I
importlib.reload(I)

def read_request(conn, limit=1 << 20):
    """Read one full HTTP request, including a Content-Length body.

    A single recv() is not enough: under load the body can arrive in a later
    TCP segment, which made the body-SSTI case fail intermittently.
    """
    data = b""
    while b"\r\n\r\n" not in data and len(data) < limit:
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    head, sep, body = data.partition(b"\r\n\r\n")
    m = re.search(rb"(?i)\r\ncontent-length:\s*(\d+)", b"\r\n" + head)
    if sep and m:
        need = int(m.group(1))
        while len(body) < need:
            chunk = conn.recv(65536)
            if not chunk:
                break
            body += chunk
    return head + sep + body

captured = []
I.finding = lambda sev, title, url, payload, evidence="": \
    captured.append((sev, title, url, payload))

class Server:
    def __init__(self, body=b"", status="200 OK", ctype="text/html", body_fn=None):
        self.body, self.status, self.ctype = body, status, ctype
        self.body_fn = body_fn
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0)); self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c, _ = self.sock.accept()
            except OSError: return
            try:
                c.settimeout(5.0); raw = read_request(c)
                body = self.body_fn(raw) if self.body_fn else self.body
                c.sendall((f"HTTP/1.1 {self.status}\r\nContent-Type: {self.ctype}\r\n"
                           f"Connection: close\r\n"
                           f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
            except OSError: pass
            finally: c.close()
    def close(self):
        self._stop = True
        try: self.sock.close()
        except OSError: pass

def run_case(name, body, expect_finding, target=None, query=None, body_fn=None, want_title=None):
    captured.clear()
    s = Server(body=body, body_fn=body_fn)
    try:
        url = target or f"http://127.0.0.1:{s.port}/"
        if query:
            url += f"?{query}"
        try: I.run([url], auth_token=None, oob_domain=None, test_xxe_upload=False)
        except TypeError: I.run([url])
    finally:
        s.close()
    got = bool(captured)
    if want_title:
        ok = any(want_title in c[1] for c in captured)
    else:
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
ssti = b'<html><body>Result: 0</body></html>'
def ssti_body(raw):
    return (b"<html><body>Result: 51317</body></html>"
            if (b"7331%2A7" in raw or b"7331*7" in raw) else ssti)
p4 = run_case("real SSTI result in body", ssti, True, query="q=test",
              body_fn=ssti_body)

# 4d. SSTI in a raw text/plain body — must fire
def body_ssti_fn(raw):
    if b"POST" in raw and b"{{=7331*7}}" in raw:
        return b"51317"
    return ssti
p4d = run_case("body SSTI doT expression", ssti, True, body_fn=body_ssti_fn)

# 4e. SSTI fingerprint ({{7*'7'}} -> 7777777 = Jinja2) then RCE escalation.
def ssti_rce_fn(raw):
    if b"popen" in raw:
        return b"uid=1000(rt) gid=1000(rt) groups=1000(rt)"
    if b"7%2A%277%27" in raw or b"7*'7'" in raw:
        return b"<html><body>Result: 7777777</body></html>"
    if b"7331%2A7" in raw or b"7331*7" in raw:
        return b"<html><body>Result: 51317</body></html>"
    return b"<html><body>Result: 0</body></html>"
p4e = run_case("SSTI fingerprint -> RCE", ssti, True, query="q=test",
               body_fn=ssti_rce_fn, want_title="SSTI RCE")
fingerprint_ok = any("SSTI (Jinja2):" in c[1] for c in captured)
print(f"[{'PASS' if fingerprint_ok else 'FAIL'}] SSTI engine fingerprint: "
      f"Jinja2 vs Twig")

# 4f. Same escalation from a raw text/plain body.
def body_ssti_rce_fn(raw):
    if b"POST" not in raw:
        return ssti
    if b"popen" in raw:
        return b"uid=1000(rt) gid=1000(rt) groups=1000(rt)"
    if b"{{7*'7'}}" in raw:
        return b"7777777"
    if b"7331*7" in raw or b"7331%2A7" in raw:
        return b"51317"
    return ssti
p4f = run_case("body SSTI -> RCE", ssti, True, body_fn=body_ssti_rce_fn,
               want_title="SSTI RCE")

# 4g. Discovered-route triage: one SQLi probe must fire on a GET route.
def route_sqli_body(raw):
    return (b"<html><title>Error: SQLITE_ERROR: near</title></html>"
            if b"27--" in raw or b"'--" in raw else b'{"status":"success"}')
route_server = Server(body=b'{"status":"success"}', body_fn=route_sqli_body)
captured.clear()
try:
    I._test_route(f"http://127.0.0.1:{route_server.port}/rest/search?q=test",
                  I.requests.Session(), None, None)
finally:
    route_server.close()
route_ok = any("SQL Injection" in c[1] for c in captured)
print(f"[{'PASS' if route_ok else 'FAIL'}] discovered-route SQLi triage: "
      f"findings={len(captured)}")

# 4b. Modern XSS payload reflection — must fire
modern = b'<html><body><input autofocus onfocus=alert(1)></body></html>'
p4b = run_case("modern XSS payload reflection", modern, True, query="q=test")

# 4c. Engine-specific SSTI (Thymeleaf *{7331*7}) — must fire
thymeleaf = b'<html><body>Result: 0</body></html>'
def thymeleaf_body(raw):
    return (b"<html><body>Result: 51317</body></html>"
            if (b"7331%2A7" in raw or b"7331*7" in raw) else thymeleaf)
p4c = run_case("Thymeleaf SSTI result in body", thymeleaf, True, query="q=test",
               body_fn=thymeleaf_body)

# 5. File with passwd-shaped content — must fire only when the attack request
# asks for the file, not because the baseline page happens to contain it.
lfi = b'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:/usr/sbin:/usr/sbin/nologin'
def lfi_body(raw):
    attack = (b"etc/passwd" in raw or b"etc%2fpasswd" in raw.lower()
              or b"..%2f" in raw.lower())
    return lfi if attack else b"<html>readme page</html>"
p5 = run_case("real /etc/passwd content", lfi, True, query="q=test",
              body_fn=lfi_body, want_title="Path Traversal/LFI")

# 5b. Common PHP/documentation strings must not be mistaken for LFI.
lfi_noise = (b"<html>www-data: HTTP_HOST SCRIPT_FILENAME /bin/sh "
             b"daemon: nobody:</html>")
p5b = run_case("LFI noise without passwd shape", lfi_noise, False,
                query="q=test")


# 6. SQLi: duplicate payloads must collapse to one finding per parameter, and
#    the injected value must replace the existing query value.
class ErrorResp:
    status_code = 500
    text = "<title>Error: SQLITE_ERROR: near UNION: syntax error</title>"
    headers = {"Content-Type": "text/html"}

class ErrorSession:
    def __init__(self):
        self.urls = []
    def get(self, url, **kw):
        self.urls.append(url)
        return ErrorResp()
    def post(self, url, **kw):
        self.urls.append(url)
        return ErrorResp()

captured.clear()
es = ErrorSession()
I.test_sqli("http://x/rest/products/search?q=test", es, [
    {"type": "get", "name": "q", "original": "test"}])
sqli_ok = (len(captured) == 1
           and all(u.count("q=") == 1 for u in es.urls)
           and "SQL Injection (error-based)" in captured[0][1])
print(f"[{'PASS' if sqli_ok else 'FAIL'}] SQLi dedupe + param replacement: "
      f"findings={len(captured)} unique_q={all(u.count('q=') == 1 for u in es.urls)}")

# 7. Boolean-blind: a true/false pair with divergent sizes must fire.
class BoolSession:
    def get(self, url, **kw):
        body = ("x" * 1200) if "1%3D1" in url else ("y" * 40)
        return type("R", (), {"status_code": 200, "text": body,
                              "headers": {"Content-Type": "text/plain"}})()
    def post(self, url, **kw):
        return self.get(url)

captured.clear()
I.test_sqli_boolean("http://x/search", BoolSession(),
                    {"type": "get", "name": "q", "original": "x"})
bool_ok = bool(captured) and "boolean-blind" in captured[0][1]
print(f"[{'PASS' if bool_ok else 'FAIL'}] SQLi boolean-blind differential: "
      f"findings={len(captured)}")

class XXEResp:
    status_code = 200
    def __init__(self, text):
        self.text = text

class XXESession:
    def __init__(self, body):
        self.body = body
    def post(self, *a, **kw):
        return XXEResp(self.body)

captured.clear()
I.test_xxe("http://x/", XXESession("<html>127.0.0.1 localhost docs</html>"))
xxe_fp_ok = not captured
print(f"[{'PASS' if xxe_fp_ok else 'FAIL'}] localhost text is not XXE")

captured.clear()
I.test_xxe("http://x/", XXESession("root:x:0:0:root:/root:/bin/bash"))
xxe_real_ok = any(item[0] == "CRITICAL" for item in captured)
print(f"[{'PASS' if xxe_real_ok else 'FAIL'}] passwd shape still fires XXE")

# 8. PHP wrapper reflection is not execution; only the marker alone fires.
class PhpResp:
    status_code = 200
    headers = {"Content-Type": "text/html"}
    def __init__(self, body):
        self.text = body


class PhpEcho:
    def get(self, *a, **k):
        return PhpResp("<html>ok</html>")
    def post(self, url, params=None, data=None, **k):
        return PhpResp(data)


class PhpExec:
    def get(self, *a, **k):
        return PhpResp("<html>ok</html>")
    def post(self, url, params=None, data=None, **k):
        import re
        m = re.search(r'echo "([^"]+)"', data or "")
        return PhpResp(m.group(1) if m else "ok")


captured.clear()
I.test_php_wrappers("http://x/", PhpEcho(), [{"name": "file"}])
php_reflection_ok = not captured
print(f"[{'PASS' if php_reflection_ok else 'FAIL'}] PHP wrapper reflection is not execution")
captured.clear()
I.test_php_wrappers("http://x/", PhpExec(), [{"name": "file"}])
php_exec_ok = any("php://input execution" in c[1] for c in captured)
print(f"[{'PASS' if php_exec_ok else 'FAIL'}] PHP wrapper marker-only execution still fires")

all_ok = all([p1, p3, p4, p4b, p4c, p4d, p4e, p4f, route_ok, fingerprint_ok,
              p5, p5b, sqli_ok, bool_ok,
              xxe_fp_ok, xxe_real_ok, php_reflection_ok, php_exec_ok])
# New SQLi families are present.
payload_labels = {label for _payload, label in getattr(I, "SQLI_PAYLOADS", [])}
new_labels = {"oracle_pipe_sleep", "sqlite_randomblob", "waf_mysql_version_comment",
              "nosql_where_sleep", "nosql_auth_bypass"}
print(f"[{'PASS' if new_labels <= payload_labels else 'FAIL'}] new SQLi payloads present")
all_ok = all_ok and new_labels <= payload_labels
print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES")
sys.exit(0 if all_ok else 1)
