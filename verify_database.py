#!/usr/bin/env python3
"""Behavioural tests for the read-only database exposure module."""
import json
import socket
import struct
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
import modules.database as D

FINDINGS = []


def reset(monkeypatch=True):
    FINDINGS.clear()
    D.FINDINGS.clear()
    D._SEEN.clear()


def severities():
    return [f["severity"] for f in D.FINDINGS]


def tcp_server(reply_func, greet_first=None):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    port = sock.getsockname()[1]
    stop = {"v": False}

    def serve():
        while not stop["v"]:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            try:
                conn.settimeout(1.0)
                if greet_first is not None:
                    conn.sendall(greet_first)
                else:
                    while True:
                        request = conn.recv(2048)
                        if not request:
                            break
                        payload = reply_func(request)
                        if payload is None:
                            break
                        conn.sendall(payload)
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return sock, port


def http_server(routes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            path = self.path.split("?")[0]
            status, ctype, body = routes.get(path, (404, "text/plain", b"no"))
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def main():
    results = []

    # Redis without auth.
    def redis_open(req):
        if b"PING" in req:
            return b"+PONG\r\n"
        if b"INFO" in req:
            return b"$42\r\n# Server\r\nredis_version:7.2.4\r\nos:Linux\r\n\r\n"
        return b""
    sock, port = tcp_server(redis_open)
    reset()
    D.check_redis("127.0.0.1", port, 2)
    results.append(check("Redis PING/INFO -> HIGH",
                         "HIGH" in severities()))
    sock.close()

    # Redis requiring auth.
    sock, port = tcp_server(lambda req: b"-NOAUTH Authentication required.\r\n")
    reset()
    D.check_redis("127.0.0.1", port, 2)
    results.append(check("Redis NOAUTH -> INFO only",
                         severities() == ["INFO"]))
    sock.close()

    # MongoDB listDatabases success.
    def mongo_open(req):
        payload = b"databases\x00totalSize\x00name\x00"
        return struct.pack("<iiii", 16 + len(payload), 1, 1, 1) + payload
    sock, port = tcp_server(mongo_open)
    reset()
    D.check_mongodb("127.0.0.1", port, 2)
    results.append(check("MongoDB listDatabases -> HIGH",
                         "HIGH" in severities()))
    sock.close()

    # MongoDB rejects with auth error.
    def mongo_auth(req):
        payload = b"Unauthorized\x00requires authentication\x00"
        return struct.pack("<iiii", 16 + len(payload), 1, 1, 1) + payload
    sock, port = tcp_server(mongo_auth)
    reset()
    D.check_mongodb("127.0.0.1", port, 2)
    results.append(check("MongoDB Unauthorized -> INFO only",
                         severities() == ["INFO"]))
    sock.close()

    # Elasticsearch open.
    srv, port = http_server({
        "/": (200, "application/json",
              json.dumps({"name": "node-1", "cluster_name": "prod",
                          "version": {"number": "8.11.0"},
                          "tagline": "You Know, for Search"}).encode()),
        "/_cluster/health": (200, "application/json",
                             b'{"cluster_name":"prod","status":"yellow"}'),
    })
    reset()
    D.check_elasticsearch("127.0.0.1", port, 2)
    results.append(check("Elasticsearch open -> HIGH",
                         "HIGH" in severities()))
    srv.shutdown()

    # Elasticsearch requires auth.
    srv, port = http_server({"/": (401, "application/json", b"{}")})
    reset()
    D.check_elasticsearch("127.0.0.1", port, 2)
    results.append(check("Elasticsearch 401 -> INFO only",
                         severities() == ["INFO"]))
    srv.shutdown()

    # CouchDB open.
    srv, port = http_server({
        "/": (200, "application/json",
              b'{"couchdb":"Welcome","version":"3.3.2"}'),
        "/_all_dbs": (200, "application/json", b'["_users","app"]'),
    })
    reset()
    D.check_couchdb("127.0.0.1", port, 2)
    results.append(check("CouchDB _all_dbs -> HIGH",
                         "HIGH" in severities()))
    srv.shutdown()

    # Memcached open.
    sock, port = tcp_server(
        lambda req: b"STAT version 1.6.21\r\nSTAT curr_items 0\r\nEND\r\n")
    reset()
    D.check_memcached("127.0.0.1", port, 2)
    results.append(check("Memcached stats -> MEDIUM",
                         "MEDIUM" in severities()))
    sock.close()

    # MySQL greeting (server speaks first).
    sock, port = tcp_server(None, greet_first=b"\x03\x00\x00\x00\x0a8.0.36\x00rest")
    reset()
    D.check_mysql("127.0.0.1", port, 2)
    results.append(check("MySQL greeting -> INFO",
                         severities() == ["INFO"]))
    sock.close()

    # PostgreSQL SSLRequest.
    sock, port = tcp_server(lambda req: b"S")
    reset()
    D.check_postgres("127.0.0.1", port, 2)
    results.append(check("PostgreSQL SSLRequest -> INFO",
                         severities() == ["INFO"]))
    sock.close()

    # Closed port produces nothing.
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead_port = closed.getsockname()[1]
    closed.close()
    reset()
    D.check_redis("127.0.0.1", dead_port, 1)
    D.check_elasticsearch("127.0.0.1", dead_port, 1)
    results.append(check("closed port -> no findings", severities() == []))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
