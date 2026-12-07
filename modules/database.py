#!/usr/bin/env python3
"""
database.py - Exposed database / datastore service audit (read-only)

Checks a small set of database and cache ports for *unauthenticated* access
using metadata-only commands:

- Redis       6379   PING + INFO server
- MongoDB     27017  OP_QUERY listDatabases (database names only)
- Elasticsearch 9200 GET / and /_cluster/health (cluster metadata only)
- CouchDB     5984   GET / and /_all_dbs (database names only)
- Memcached   11211  stats
- MySQL       3306   server greeting (version only)
- PostgreSQL  5432   SSLRequest (service identification only)
- MSSQL       1433   TCP reachability + prelogin (service identification only)

It never authenticates, never writes, never changes configuration, and never
reads documents. SQL services are reported as INFO because a reachable port is
not a vulnerability by itself.

Config (optional, --database database.json):

{"hosts": ["db.example.com"], "ports": [6379, 9200], "timeout": 4}

Without a config, target URL hostnames are used with the default port list.
"""
import json
import socket
import struct
import time
from typing import List

try:
    import requests
except Exception:  # pragma: no cover
    requests = None

DEFAULT_PORTS = [6379, 9200, 27017, 5984, 11211, 3306, 5432, 1433]
FINDINGS = []
_SEEN = set()


def finding(severity, title, target, detail="", evidence=""):
    key = (title, target)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    entry = {"module": "database", "severity": severity, "title": title,
             "url": target, "detail": detail,
             "evidence": str(evidence)[:400], "confidence": "candidate"}
    FINDINGS.append(entry)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title} :: {detail}", flush=True)
    return entry


def _connect(host, port, timeout):
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def _read_some(sock, limit=8192, timeout=None):
    if timeout is not None:
        sock.settimeout(timeout)
    chunks = []
    total = 0
    try:
        while total < limit:
            data = sock.recv(min(2048, limit - total))
            if not data:
                break
            chunks.append(data)
            total += len(data)
    except (socket.timeout, OSError):
        pass
    return b"".join(chunks)


def _recv_until(sock, marker, limit=8192, timeout=2.0):
    sock.settimeout(timeout)
    data = b""
    try:
        while len(data) < limit and marker not in data:
            chunk = sock.recv(min(2048, limit - len(data)))
            if not chunk:
                break
            data += chunk
    except (socket.timeout, OSError):
        pass
    return data


# ── Redis ────────────────────────────────────────────────────────────────

def check_redis(host, port, timeout):
    try:
        sock = _connect(host, port, timeout)
    except OSError:
        return
    try:
        sock.sendall(b"PING\r\n")
        reply = _recv_until(sock, b"\r\n", 256, timeout)
        if not reply.startswith(b"+PONG"):
            if b"NOAUTH" in reply:
                finding("INFO", "Redis requires authentication",
                        f"tcp://{host}:{port}", "PING returned NOAUTH")
            return
        sock.sendall(b"INFO server\r\n")
        info = _recv_until(sock, b"redis_version:", 4096, timeout)
        info += _read_some(sock, 4096, 0.5)
        info = info.decode("latin-1", "replace")
        version = ""
        for line in info.splitlines():
            if line.startswith("redis_version:"):
                version = line.split(":", 1)[1].strip()
                break
        finding("HIGH", "Redis without authentication",
                f"tcp://{host}:{port}",
                f"PING=PONG version={version or 'unknown'}",
                "Redis accepted commands without AUTH. Read-only proof "
                "(PING + INFO server); no writes or config changes were made.")
    finally:
        sock.close()


# ── MongoDB ──────────────────────────────────────────────────────────────

def _cstring(text):
    return text.encode() + b"\x00"


def _bson_int_doc(fields):
    body = b""
    for name, value in fields:
        body += b"\x10" + _cstring(name) + struct.pack("<i", value)
    body += b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def _mongo_query(collection, document):
    payload = (struct.pack("<i", 0) + _cstring(collection)
               + struct.pack("<i", 0) + struct.pack("<i", -1) + document)
    header = struct.pack("<iiii", 16 + len(payload), 1, 0, 2004)
    return header + payload


def check_mongodb(host, port, timeout):
    try:
        sock = _connect(host, port, timeout)
    except OSError:
        return
    try:
        sock.sendall(_mongo_query("admin.$cmd", _bson_int_doc(
            [("listDatabases", 1)])))
        reply = _read_some(sock, 8192, timeout)
    except OSError:
        return
    finally:
        sock.close()
    if not reply:
        return
    lowered = reply.lower()
    if b"databases" in reply and b"totalsize" in lowered:
        finding("HIGH", "MongoDB without authentication",
                f"tcp://{host}:{port}",
                "listDatabases returned database metadata without auth",
                "Read-only proof: admin listDatabases. No documents were read.")
    elif b"unauthorized" in lowered or b"requires authentication" in lowered:
        finding("INFO", "MongoDB requires authentication",
                f"tcp://{host}:{port}", "listDatabases rejected")


# ── HTTP datastores (Elasticsearch / CouchDB) ────────────────────────────

def _http_json(url, timeout, headers=None):
    if requests is None:
        return None
    try:
        response = requests.get(url, timeout=timeout, verify=False,
                                headers=headers or {}, allow_redirects=False)
    except Exception:
        return None
    try:
        data = response.json()
    except Exception:
        data = None
    return response, data


def check_elasticsearch(host, port, timeout):
    result = _http_json(f"http://{host}:{port}/", timeout)
    if not result:
        return
    response, data = result
    if response.status_code == 401 or response.status_code == 403:
        finding("INFO", "Elasticsearch requires authentication",
                f"tcp://{host}:{port}", f"HTTP {response.status_code}")
        return
    if response.status_code != 200 or not isinstance(data, dict):
        return
    version = (data.get("version") or {}).get("number") or ""
    tagline = data.get("tagline") or ""
    if "search" in tagline.lower() or version:
        detail = f"version={version or 'unknown'}"
        health = _http_json(f"http://{host}:{port}/_cluster/health", timeout)
        cluster = ""
        if health and isinstance(health[1], dict):
            cluster = health[1].get("cluster_name") or ""
            detail += f" cluster={cluster or 'unknown'}"
        finding("HIGH", "Elasticsearch without authentication",
                f"tcp://{host}:{port}", detail,
                "Read-only proof: GET / and /_cluster/health. No indices or "
                "documents were read.")


def check_couchdb(host, port, timeout):
    result = _http_json(f"http://{host}:{port}/", timeout)
    if not result:
        return
    response, data = result
    if response.status_code != 200 or not isinstance(data, dict):
        return
    if "couchdb" not in str(data.get("couchdb", "")).lower() and \
            "welcome" not in str(data.get("couchdb", "")).lower():
        return
    version = data.get("version") or ""
    dbs = _http_json(f"http://{host}:{port}/_all_dbs", timeout)
    if dbs and dbs[0].status_code == 200 and isinstance(dbs[1], list):
        finding("HIGH", "CouchDB without authentication",
                f"tcp://{host}:{port}",
                f"version={version or 'unknown'} databases={len(dbs[1])}",
                "Read-only proof: GET /_all_dbs. Database names only; no "
                "documents were read.")
    elif dbs and dbs[0].status_code in (401, 403):
        finding("INFO", "CouchDB requires authentication",
                f"tcp://{host}:{port}", f"version={version or 'unknown'}")


# ── Memcached ────────────────────────────────────────────────────────────

def check_memcached(host, port, timeout):
    try:
        sock = _connect(host, port, timeout)
    except OSError:
        return
    try:
        sock.sendall(b"stats\r\n")
        reply = _recv_until(sock, b"END\r\n", 8192, timeout)
        if b"END\r\n" not in reply:
            reply += _read_some(sock, 8192, 0.5)
        reply = reply.decode("latin-1", "replace")
    except OSError:
        return
    finally:
        sock.close()
    if "STAT version" not in reply:
        return
    version = ""
    for line in reply.splitlines():
        if line.startswith("STAT version "):
            version = line.split(" ", 2)[2].strip()
            break
    finding("MEDIUM", "Memcached without authentication",
            f"tcp://{host}:{port}", f"version={version or 'unknown'}",
            "Read-only proof: stats. Memcached exposes cache metadata and can "
            "be abused for cache poisoning or data disclosure.")


# ── SQL services: identification only ────────────────────────────────────

def check_mysql(host, port, timeout):
    try:
        sock = _connect(host, port, timeout)
    except OSError:
        return
    try:
        greeting = _read_some(sock, 256, timeout)
    except OSError:
        return
    finally:
        sock.close()
    if len(greeting) < 5 or greeting[4:5] != b"\x0a":
        return
    version = greeting[5:].split(b"\x00", 1)[0].decode("latin-1", "replace")
    finding("INFO", "MySQL service reachable",
            f"tcp://{host}:{port}", f"version={version or 'unknown'}",
            "Server greeting only; authentication was not attempted.")


def check_postgres(host, port, timeout):
    try:
        sock = _connect(host, port, timeout)
    except OSError:
        return
    try:
        sock.sendall(struct.pack("!ii", 8, 80877103))  # SSLRequest
        reply = sock.recv(1)
    except OSError:
        return
    finally:
        sock.close()
    if reply in (b"S", b"N"):
        finding("INFO", "PostgreSQL service reachable",
                f"tcp://{host}:{port}", "SSLRequest answered",
                "Service identification only; authentication was not attempted.")


def check_mssql(host, port, timeout):
    try:
        sock = _connect(host, port, timeout)
    except OSError:
        return
    try:
        # Minimal TDS prelogin packet (VERSION/ENCRYPTION options).
        payload = bytes.fromhex(
            "00001a00060100200001020021000103002200040400260001ff")
        header = bytes([0x12, 0x01]) + struct.pack("!H", 8 + len(payload)) \
            + bytes([0x00, 0x00, 0x01, 0x00])
        sock.sendall(header + payload)
        reply = _read_some(sock, 512, timeout)
    except OSError:
        return
    finally:
        sock.close()
    if not reply or reply[0] not in (0x04, 0x12):
        return
    finding("INFO", "MSSQL service reachable",
            f"tcp://{host}:{port}", "TDS prelogin answered",
            "Service identification only; authentication was not attempted.")


CHECKS = {
    6379: check_redis,
    9200: check_elasticsearch,
    27017: check_mongodb,
    5984: check_couchdb,
    11211: check_memcached,
    3306: check_mysql,
    5432: check_postgres,
    1433: check_mssql,
}


def _targets_from_urls(targets):
    hosts = []
    for target in targets:
        text = str(target)
        if "://" in text:
            text = text.split("://", 1)[1]
        host = text.split("/", 1)[0].split(":", 1)[0]
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def run(targets: List[str], database=None, module_timeout: int = 120):
    config = {}
    if isinstance(database, str) and database:
        try:
            with open(database) as fh:
                config = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] database: cannot read config: {exc}", flush=True)
            return []
    elif isinstance(database, dict):
        config = database

    hosts = config.get("hosts") or _targets_from_urls(targets)
    ports = [int(p) for p in (config.get("ports") or DEFAULT_PORTS)]
    timeout = float(config.get("timeout") or 4)
    deadline = time.time() + max(20.0, float(module_timeout) * 0.8)

    for host in hosts:
        for port in ports:
            if time.time() > deadline:
                print("   [~] database: module budget reached", flush=True)
                return FINDINGS
            check = CHECKS.get(port)
            if check is None:
                continue
            try:
                check(host, port, timeout)
            except Exception as exc:  # noqa: BLE001
                print(f"   [!] database {host}:{port}: {exc}", flush=True)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
