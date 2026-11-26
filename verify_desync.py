import socket, threading, sys, importlib, re
sys.path.insert(0, ".")
from modules import desync as D
importlib.reload(D)

captured = []
D.finding = lambda sev, title, url, detail, ev: captured.append((sev, title, detail))

class DesyncServer:
    """Returns a *different* number of responses depending on the request.
    This is what a real TE.TE desync target looks like."""
    def __init__(self, benign_payload, smuggle_payload):
        self.benign = benign_payload
        self.smuggle = smuggle_payload
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._hits = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self._hits += 1
            try:
                c.settimeout(2.0)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(65535)
                    if not chunk: break
                    data += chunk
                # read the body if Content-Length declared
                m = re.search(rb"Content-Length:\s*(\d+)", data, re.I)
                if m:
                    need = int(m.group(1))
                    hdr_end = data.find(b"\r\n\r\n") + 4
                    while len(data) - hdr_end < need:
                        chunk = c.recv(65535)
                        if not chunk: break
                        data += chunk
                is_smuggle = b"Transfer-Encoding" in data or b"5c\r\n" in data
                c.sendall(self.smuggle if is_smuggle else self.benign)
            except (socket.timeout, OSError):
                pass
            finally:
                c.close()

    def close(self):
        self._stop = True
        try: self.sock.close()
        except OSError: pass

def run_case(name, benign, smuggle, expect_finding):
    srv = DesyncServer(benign, smuggle)
    try:
        url = f"http://127.0.0.1:{srv.port}/"
        captured.clear()
        D.test_tete(url, baseline=None)
        got = bool(captured)
        ok = (got == expect_finding)
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: expected={expect_finding} got={got} hits={srv._hits}")
        for c in captured:
            print("        ->", c[1], "|", c[2])
        return ok
    finally:
        srv.close()

one_301 = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://x/\r\nContent-Length: 0\r\n\r\n"
two_200 = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" * 2
one_200 = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
two_3xx = (b"HTTP/1.1 301 Moved Permanently\r\nLocation: /a\r\nContent-Length: 0\r\n\r\n"
           b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n")

all_ok  = run_case("benign=1x301, smuggle=1x301   (chatty, not desync)", one_301, one_301, False)
all_ok &= run_case("benign=1x200, smuggle=2x200   (REAL desync)",       one_200, two_200, True)
all_ok &= run_case("benign=1x301, smuggle=301+302 (redirect chain)",    one_301, two_3xx, False)
print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES — do not deploy")
sys.exit(0 if all_ok else 1)
