#!/usr/bin/env python3
"""Behavioural tests for the active port scanner (local only)."""
import json
import socket
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, ".")
import modules.ports as P


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


class BannerServer:
    def __init__(self, banner):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self.stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn.sendall(self.banner)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self.stop = True
        self.sock.close()


class H(BaseHTTPRequestHandler):
    server_version = "TestServer/1.0"
    sys_version = ""

    def log_message(self, *a):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    do_GET = do_HEAD


def main():
    results = []

    banner = BannerServer(b"SSH-2.0-OpenSSH_9.0\r\n")
    with tempfile.TemporaryDirectory() as tmp:
        P.FINDINGS.clear()
        P._SEEN.clear()
        findings = P.run(["127.0.0.1"],
                         ports={"hosts": ["127.0.0.1"],
                                "ports": [banner.port],
                                "output_dir": tmp, "timeout": 1})
        results.append(check("SSH banner port is open",
                             any(f["title"] == "Open TCP port" and
                                 "SSH-2.0" in f["detail"] for f in findings)))
        out = Path(tmp) / "ports_127.0.0.1.json"
        results.append(check("port JSON written",
                             out.exists() and
                             json.loads(out.read_text())["open"]))
    banner.close()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    with tempfile.TemporaryDirectory() as tmp:
        P.FINDINGS.clear()
        P._SEEN.clear()
        findings = P.run(["127.0.0.1"],
                         ports={"hosts": ["127.0.0.1"], "ports": [port],
                                "http_ports": [port],
                                "output_dir": tmp, "timeout": 1})
        results.append(check("HTTP HEAD banner is parsed",
                             any("TestServer/1.0" in f["detail"]
                                 for f in findings)))
    srv.shutdown()

    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead_port = closed.getsockname()[1]
    closed.close()
    P.FINDINGS.clear()
    P._SEEN.clear()
    P.run(["127.0.0.1"],
          ports={"hosts": ["127.0.0.1"], "ports": [dead_port],
                 "timeout": 0.5, "output_dir": tempfile.mkdtemp()})
    results.append(check("closed port produces no open-port finding",
                         not any(f["title"] == "Open TCP port"
                                 for f in P.FINDINGS)))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
