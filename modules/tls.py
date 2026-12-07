#!/usr/bin/env python3
"""
tls.py - active TLS certificate and protocol inventory (read-only)

Connects to common TLS ports, reads the leaf certificate, and reports:

- subject/issuer/SAN inventory and expiry
- expired or soon-to-expire certificates
- hostname coverage
- negotiated protocol/cipher
- certificate verification failure (self-signed, wrong host, untrusted chain)

No application data is sent. Config (--tls tls.json):

{"hosts": ["example.com"], "ports": [443, 8443], "timeout": 5,
 "server_hostname": "example.com", "output_dir": "recon_out"}
"""
import json
import socket
import ssl
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path
from typing import List

try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
except Exception:  # pragma: no cover
    x509 = None

FINDINGS = []
_SEEN = set()
DEFAULT_PORTS = [443, 8443]


def finding(severity, title, target, detail="", evidence=""):
    key = (title, target, detail)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    entry = {"module": "tls", "severity": severity, "title": title,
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


def _names(cert):
    names = set()
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
        names.update(san.get_values_for_type(x509.DNSName))
    except Exception:
        pass
    try:
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            names.add(attr.value)
    except Exception:
        pass
    return sorted(names)


def _probe(host, port, timeout, sni=None):
    sni = sni or host
    target = f"{host}:{port}"
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except Exception:
        return None
    info = {"host": host, "port": port, "sni": sni}
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with context.wrap_socket(raw, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
            info["tls_version"] = tls.version()
            info["cipher"] = tls.cipher()[0] if tls.cipher() else ""
    except Exception as exc:  # noqa: BLE001
        try:
            raw.close()
        except OSError:
            pass
        finding("INFO", "TLS handshake failed", target,
                f"{type(exc).__name__}: {exc}")
        return None

    if not der or x509 is None:
        finding("INFO", "TLS service reachable", target,
                f"version={info.get('tls_version')} cipher={info.get('cipher')}")
        return info

    try:
        cert = x509.load_der_x509_certificate(der)
        info.update({
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "names": _names(cert),
        })
    except Exception as exc:  # noqa: BLE001
        finding("INFO", "TLS certificate could not be parsed", target,
                f"{type(exc).__name__}: {exc}")
        return info

    names = info.get("names") or []
    detail = (f"subject={info.get('subject')} issuer={info.get('issuer')} "
              f"names={len(names)} version={info.get('tls_version')}")
    finding("INFO", "TLS certificate inventory", target, detail,
            json.dumps(info)[:400])

    try:
        when = datetime.fromisoformat(info["not_after"])
        days = (when - datetime.now(timezone.utc)).days
        if days < 0:
            finding("MEDIUM", "TLS certificate expired", target,
                    f"notAfter={info['not_after']}", json.dumps(info)[:400])
        elif days < 30:
            finding("LOW", "TLS certificate expires soon", target,
                    f"notAfter={info['not_after']} ({days} days)",
                    json.dumps(info)[:400])
    except ValueError:
        pass

    if names and not any(fnmatch(sni.lower(), name.lower()) for name in names):
        finding("MEDIUM", "TLS certificate does not cover the hostname", target,
                f"sni={sni} names={', '.join(names[:6])}",
                json.dumps(info)[:400])

    try:
        verify = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as check:
            with verify.wrap_socket(check, server_hostname=sni):
                pass
    except ssl.SSLCertVerificationError as exc:
        finding("MEDIUM", "TLS certificate verification failed", target,
                f"{exc.verify_message or exc}", json.dumps(info)[:400])
    except Exception:
        pass
    return info


def run(targets: List[str], tls=None, module_timeout: int = 120):
    config = {}
    if isinstance(tls, str) and tls:
        try:
            with open(tls) as fh:
                config = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] tls: cannot read config: {exc}", flush=True)
            return []
    elif isinstance(tls, dict):
        config = tls

    hosts = list(config.get("hosts") or [])
    for target in targets:
        host = _host_from_target(target)
        if host and host not in hosts:
            hosts.append(host)
    if not hosts:
        print("[SKIP] tls: no host target", flush=True)
        return []

    ports = [int(p) for p in (config.get("ports") or DEFAULT_PORTS)]
    timeout = float(config.get("timeout") or 5)
    sni_override = config.get("server_hostname")
    outdir = config.get("output_dir") or "recon_out"
    Path(outdir).mkdir(parents=True, exist_ok=True)

    results = {}
    for host in hosts:
        print(f"\n\033[1;35m[*] TLS inventory → {host}\033[0m", flush=True)
        host_results = []
        for port in ports:
            info = _probe(host, port, timeout, sni_override)
            if info:
                host_results.append(info)
        results[host] = host_results
        path = Path(outdir) / f"tls_{host}.json"
        path.write_text(json.dumps({"host": host, "endpoints": host_results},
                                   indent=2, sort_keys=True))
        print(f"   [*] {len(host_results)} TLS endpoint(s) -> {path}")

    return FINDINGS


if __name__ == "__main__":
    import sys
    print(json.dumps(run(sys.argv[1:]), indent=2))
