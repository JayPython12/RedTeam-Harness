#!/usr/bin/env python3
"""Behavioural tests for modules/protocol_attacks.py (WebDAV + JSONP)."""
import contextlib
import importlib
import io
import socket
import sys
import threading
from urllib.parse import parse_qs

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.protocol_attacks as P  # noqa: E402
importlib.reload(P)

captured = []
P.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

WEBDAV_PATHS = {"/"}
JSONP_PATHS = {"/api/user"}


class Server:
    def __init__(self, mode):
        self.mode = mode
        self._stop = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _send(self, c, status, body=b"", ctype="text/plain", extra=""):
        head = (f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n"
                f"Connection: close\r\n{extra}"
                f"Content-Length: {len(body)}\r\n\r\n")
        c.sendall(head.encode() + body)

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
                req = c.recv(65535).decode("latin-1", "replace")
                parts = req.split(" ")
                method = parts[0] if parts else ""
                raw = parts[1] if len(parts) > 1 else "/"
                path = raw.split("?")[0]
                qs = parse_qs(raw.split("?", 1)[1]) if "?" in raw else {}

                if self.mode == "webdav" and path in WEBDAV_PATHS:
                    if method == "OPTIONS":
                        self._send(c, "200 OK", b"", "text/plain",
                                   "Allow: OPTIONS, GET, PROPFIND, MKCOL, PUT\r\n"
                                   "DAV: 1\r\n")
                    elif method == "PROPFIND":
                        self._send(c, "207 Multi-Status",
                                   b"<D:multistatus xmlns:D='DAV:'/>",
                                   "application/xml")
                    else:
                        self._send(c, "200 OK", b"ok")
                elif self.mode == "jsonp" and path in JSONP_PATHS:
                    cb = next(iter(qs.values()))[0] if qs else "cb"
                    self._send(c, "200 OK",
                               (cb + '({"user":"x"})').encode(),
                               "application/javascript")
                else:
                    self._send(c, "404 Not Found", b"")
            except Exception:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def run_case(name, mode, check):
    captured.clear()
    s = Server(mode)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            P.run([f"http://127.0.0.1:{s.port}/"], auth_token=None)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        s.close()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("benign: everything 404", "none", lambda c: len(c) == 0),
        run_case("WebDAV enabled + PROPFIND listing", "webdav",
                 lambda c: any("WebDAV" in t for _, t, _ in c)),
        run_case("JSONP arbitrary callback", "jsonp",
                 lambda c: any("JSONP" in t for _, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
