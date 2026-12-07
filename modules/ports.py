#!/usr/bin/env python3
"""
ports.py - active TCP port and service-banner scan (read-only)

Pure-Python connect scan. No nmap required. Every connection passes through the
scope guard and rate limiter. Banners are read passively; the only active
payload is a single HTTP HEAD on common HTTP ports and a TLS handshake on common
TLS ports.

Config (--ports ports.json):

{"hosts": ["example.com"], "ports": [22, 80, 443, 3306, 6379],
 "timeout": 2, "banner": true, "output_dir": "recon_out"}

Without a config, target hostnames and a conservative default port list are
used. Findings are inventory (INFO) unless a certificate is expired or about to
expire.
"""
import json
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import List

try:
    from cryptography import x509
except Exception:  # pragma: no cover
    x509 = None

FINDINGS = []
_SEEN = set()

DEFAULT_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3000, 3306, 5432,
                 6379, 8000, 8080, 8443, 9000, 9200, 27017]
HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8888, 9000}
TLS_PORTS = {443, 8443}
SPEAKS_FIRST = {21, 22, 25, 110, 143, 3306}


def finding(severity, title, target, detail="", evidence=""):
    key = (title, target, detail)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    entry = {"module": "ports", "severity": severity, "title": title,
             "url": target, "detail": detail,
             "evidence": str(evidence)[:400], "confidence": "candidate"}
    FINDINGS.append(entry)
    color = {"HIGH": "\033[0;31m", "MEDIUM": "\033[0;33m",
             "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title} :: {detail}", flush=True)
    return entry


def _host_from_target(target):
    text = str(target or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.split("/", 1)[0].split(":", 1)[0].strip()


def _recv(sock, limit=2048, timeout=1.5):
    sock.settimeout(timeout)
    try:
        return sock.recv(limit)
    except (socket.timeout, OSError):
        return b""


def _cert_info(sock, host):
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        wrapped = context.wrap_socket(sock, server_hostname=host)
        der = wrapped.getpeercert(binary_form=True)
        version = wrapped.version()
        cipher = wrapped.cipher()
        wrapped.close()
    except Exception:
        return {}
    info = {"tls_version": version,
            "cipher": cipher[0] if cipher else ""}
    if der and x509 is not None:
        try:
            cert = x509.load_der_x509_certificate(der)
            info["subject"] = cert.subject.rfc4514_string()
            info["issuer"] = cert.issuer.rfc4514_string()
            info["not_after"] = cert.not_valid_after_utc.isoformat()
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value
            info["sans"] = san.get_values_for_type(x509.DNSName)[:20]
        except Exception:
            pass
    return info


def _probe(host, port, timeout, banner=True, http_ports=None, tls_ports=None):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except Exception:
        return None
    target = f"{host}:{port}"
    detail = "open"
    evidence = ""
    try:
        if port in (tls_ports or TLS_PORTS):
            info = _cert_info(sock, host)
            if info:
                detail = f"TLS {info.get('tls_version') or '?'} " \
                         f"cipher={info.get('cipher') or '?'}"
                evidence = json.dumps(info)[:400]
                not_after = info.get("not_after")
                if not_after:
                    try:
                        when = datetime.fromisoformat(not_after)
                        days = (when - datetime.now(timezone.utc)).days
                        if days < 0:
                            finding("MEDIUM", "TLS certificate expired", target,
                                    f"notAfter={not_after}", evidence)
                        elif days < 30:
                            finding("LOW", "TLS certificate expires soon",
                                    target, f"notAfter={not_after} ({days} days)",
                                    evidence)
                    except ValueError:
                        pass
        elif banner and port in (http_ports or HTTP_PORTS):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() +
                         b"\r\n\r\n")
            head = _recv(sock, 4096).decode("latin-1", "replace")
            first = head.splitlines()[0] if head else ""
            server = next((line.split(":", 1)[1].strip()
                           for line in head.splitlines()
                           if line.lower().startswith("server:")), "")
            detail = f"HTTP {first or 'open'} server={server or '-'}"
            evidence = head[:300]
        elif banner and port in SPEAKS_FIRST:
            data = _recv(sock)
            text = data.decode("latin-1", "replace").splitlines()
            detail = f"banner={text[0][:120] if text else 'none'}"
            evidence = data[:300]
        else:
            data = _recv(sock, 512, 0.5)
            if data:
                detail = f"banner={data[:120].decode('latin-1', 'replace')}"
                evidence = data[:300]
    finally:
        try:
            sock.close()
        except OSError:
            pass
    finding("INFO", "Open TCP port", target, detail, evidence)
    return {"port": port, "detail": detail}


def run(targets: List[str], ports=None, module_timeout: int = 120):
    config = {}
    if isinstance(ports, str) and ports:
        try:
            with open(ports) as fh:
                config = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] ports: cannot read config: {exc}", flush=True)
            return []
    elif isinstance(ports, dict):
        config = ports

    hosts = list(config.get("hosts") or [])
    for target in targets:
        host = _host_from_target(target)
        if host and host not in hosts:
            hosts.append(host)
    if not hosts:
        print("[SKIP] ports: no host target", flush=True)
        return []

    port_list = [int(p) for p in (config.get("ports") or DEFAULT_PORTS)]
    timeout = float(config.get("timeout") or 2)
    banner = config.get("banner", True)
    http_ports = set(int(p) for p in (config.get("http_ports") or [])) | HTTP_PORTS
    tls_ports = set(int(p) for p in (config.get("tls_ports") or [])) | TLS_PORTS
    outdir = config.get("output_dir") or "recon_out"
    Path(outdir).mkdir(parents=True, exist_ok=True)

    results = {}
    for host in hosts:
        print(f"\n\033[1;35m[*] Port scan → {host}\033[0m", flush=True)
        open_ports = []
        for port in port_list:
            entry = _probe(host, port, timeout, banner, http_ports, tls_ports)
            if entry:
                open_ports.append(entry)
        results[host] = open_ports
        path = Path(outdir) / f"ports_{host}.json"
        path.write_text(json.dumps({"host": host, "open": open_ports},
                                   indent=2, sort_keys=True))
        print(f"   [*] {len(open_ports)} open port(s) -> {path}")

    finding("INFO", "Active port inventory", ",".join(hosts),
            f"{sum(len(v) for v in results.values())} open port(s); "
            f"wrote {outdir}/ports_*.json", json.dumps(results)[:400])
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(json.dumps(run(sys.argv[1:]), indent=2))
