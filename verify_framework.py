#!/usr/bin/env python3
"""Behavioural tests for modules/framework_misconfig.py (Spring Actuator)."""
import contextlib
import importlib
import io
import socket
import sys
import threading

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.framework_misconfig as F  # noqa: E402
importlib.reload(F)

captured = []
F.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

ENV_BODY = (b'{"propertySources":[{"name":"systemEnvironment",'
            b'"properties":{"spring.datasource.password":{"value":"S3cret"},'
            b'"spring.datasource.url":{"value":"jdbc:mysql://db/prod"}}}]}')
SPA_BODY = (b'<!doctype html><html><head><title>Loading...</title>'
            b'<script src="/user-panel/js/main.js"></script></head>'
            b'<body><div id="initial-loader"></div></body></html>')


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

    def _send(self, c, status, body=b"", ctype="text/plain"):
        head = (f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n"
                f"Connection: close\r\nContent-Length: {len(body)}\r\n\r\n")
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
                path = parts[1].split("?")[0] if len(parts) > 1 else "/"

                if self.mode == "spa":
                    self._send(c, "200 OK", SPA_BODY, "text/html; charset=utf-8")
                elif self.mode == "env" and path == "/actuator/env":
                    self._send(c, "200 OK", ENV_BODY, "application/json")
                elif self.mode == "heapdump" and path == "/actuator/heapdump":
                    self._send(c, "200 OK", b"\x00" * 12000,
                               "application/octet-stream")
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
            F.run([f"http://127.0.0.1:{s.port}/"], auth_token=None)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        s.close()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("benign: everything 404", "none",
                 lambda c: len(c) == 0),
        run_case("spa shell on every path is not a finding", "spa",
                 lambda c: len(c) == 0),
        run_case("actuator/env exposes password", "env",
                 lambda c: any(s == "CRITICAL" and "env" in t.lower()
                               for s, t, _ in c)),
        run_case("actuator/heapdump exposed", "heapdump",
                 lambda c: any("heap" in t.lower() for s, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
