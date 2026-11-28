#!/usr/bin/env python3
"""Behavioural tests for modules/websocket_attacks.py (upgrade + origin)."""
import base64
import contextlib
import hashlib
import importlib
import io
import re
import socket
import sys
import threading

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.websocket_attacks as W  # noqa: E402
importlib.reload(W)

captured = []
W.finding = lambda sev, title, url, detail="", evidence="": \
    captured.append((sev, title, url))

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WSServer:
    def __init__(self, accept):
        self.accept = accept
        self._stop = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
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
                data = c.recv(4096).decode("latin-1", "replace")
                if self.accept:
                    m = re.search(r"Sec-WebSocket-Key:\s*(\S+)", data, re.I)
                    key = m.group(1) if m else ""
                    acc = base64.b64encode(
                        hashlib.sha1((key + GUID).encode()).digest()).decode()
                    c.sendall((
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {acc}\r\n\r\n").encode())
                else:
                    c.sendall(b"HTTP/1.1 403 Forbidden\r\n"
                              b"Content-Length: 0\r\nConnection: close\r\n\r\n")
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


def run_case(name, accept, check):
    captured.clear()
    s = WSServer(accept)
    ws_url = f"ws://127.0.0.1:{s.port}/ws"
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            W.test_unauth_upgrade(ws_url)
            W.test_origin_bypass(ws_url)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        s.close()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def main():
    results = [
        run_case("benign: upgrade rejected with 403", False,
                 lambda c: len(c) == 0),
        run_case("unauth upgrade + evil origin accepted", True,
                 lambda c: any("without authentication" in t for _, t, _ in c)
                 and any("origin" in t.lower() for _, t, _ in c)),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
