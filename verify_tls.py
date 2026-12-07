#!/usr/bin/env python3
"""Behavioural tests for the active TLS inventory (local TLS servers)."""
import json
import socket
import ssl
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, ".")
import modules.tls as T
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def make_cert(directory, cn, sans, not_before, not_after):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(
            [x509.DNSName(name) for name in sans]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = Path(directory) / "cert.pem"
    key_path = Path(directory) / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return str(cert_path), str(key_path)


class TLSServer:
    def __init__(self, cert_path, key_path):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        self.context = context
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                conn.settimeout(2)
                tls = self.context.wrap_socket(conn, server_side=True)
                tls.close()
            except Exception:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self):
        self.stop = True
        self.sock.close()


def run_case(name, cert_name, sans, not_before, not_after, sni,
             expected_title):
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = make_cert(tmp, cert_name, sans, not_before, not_after)
        server = TLSServer(cert, key)
        try:
            T.FINDINGS.clear()
            T._SEEN.clear()
            T.run(["localhost"],
                  tls={"hosts": ["localhost"], "ports": [server.port],
                       "timeout": 2, "server_hostname": sni,
                       "output_dir": tmp})
            found = any(expected_title in f["title"] for f in T.FINDINGS)
            print(f"  findings: {[(f['severity'], f['title']) for f in T.FINDINGS]}")
            return check(name, found)
        finally:
            server.close()


def main():
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    results = [
        run_case("inventory + self-signed verification failure", "localhost",
                 ["localhost"], now - timedelta(days=1),
                 now + timedelta(days=365), "localhost",
                 "verification failed"),
        run_case("expired certificate", "localhost", ["localhost"],
                 now - timedelta(days=400), now - timedelta(days=2),
                 "localhost", "certificate expired"),
        run_case("hostname mismatch", "other.local", ["other.local"],
                 now - timedelta(days=1), now + timedelta(days=365),
                 "localhost", "does not cover the hostname"),
    ]

    with tempfile.TemporaryDirectory() as tmp:
        cert, key = make_cert(tmp, "localhost", ["localhost"],
                              now - timedelta(days=1),
                              now + timedelta(days=365))
        server = TLSServer(cert, key)
        try:
            T.FINDINGS.clear()
            T._SEEN.clear()
            T.run(["localhost"],
                  tls={"hosts": ["localhost"], "ports": [server.port],
                       "timeout": 2, "server_hostname": "localhost",
                       "output_dir": tmp})
            out = Path(tmp) / "tls_localhost.json"
            data = json.loads(out.read_text()) if out.exists() else {}
            results.append(check("TLS JSON inventory written",
                                 out.exists() and data.get("endpoints")))
        finally:
            server.close()

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
