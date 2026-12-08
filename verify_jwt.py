#!/usr/bin/env python3
"""Behavioural tests for modules/jwt_audit.py (token acceptance)."""
import base64
import contextlib
import importlib
import io
import json
import sys
import tempfile
import threading
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.jwt_audit as J  # noqa: E402
importlib.reload(J)

captured = []


def fake_finding(sev, title, url, detail="", evidence=""):
    item = {"severity": sev, "title": title, "url": url,
            "detail": detail, "evidence": evidence}
    captured.append(item)
    return item


J.finding = fake_finding

MODE = "fixed"
VALID = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
         "eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIiwiZXhwIjo0MTAyNDQ0ODAwfQ."
         "c2lnbmF0dXJl")
PROTECTED = {"sub": "alice", "role": "user"}
CONFUSED = None
PUBLIC_PEM_PATH = None
PUBLIC_PEM_BYTES = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if MODE == "fixed":
            ok = token == VALID
        elif MODE == "confused":
            ok = token == VALID
            parts = token.split(".")
            if not ok and len(parts) == 3 and PUBLIC_PEM_BYTES:
                import hashlib
                import hmac
                message = f"{parts[0]}.{parts[1]}".encode()
                expected = hmac.new(PUBLIC_PEM_BYTES, message,
                                    hashlib.sha256).digest()
                try:
                    supplied = J._b64d(parts[2])
                except Exception:  # noqa: BLE001
                    supplied = b""
                ok = hmac.compare_digest(expected, supplied)
        else:
            # vulnerable: any decodable 3-part token is accepted
            ok = len(token.split(".")) == 3 and bool(token.split(".")[1])
        body = json.dumps(PROTECTED if ok else {"error": "unauthorized"}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_case(name, mode, check, extra=None):
    global MODE
    MODE = mode
    captured.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cfg = {"confirm": True, "endpoint": "/api/me", "method": "GET",
           "token": VALID, "allow_state_change": False}
    if extra:
        cfg.update(extra)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(cfg, fh)
        path = fh.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            J.run([f"http://127.0.0.1:{srv.server_address[1]}"], jwt_audit=path)
    except Exception as e:  # noqa: BLE001
        print(f"  exception: {e}")
    finally:
        srv.shutdown()
    ok = check(captured)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {len(captured)} findings")
    return ok


def weak_secret():
    import hashlib
    import hmac
    header = J._b64e(json.dumps({"alg": "HS256", "typ": "JWT"},
                                separators=(",", ":")).encode())
    payload = J._b64e(json.dumps({"sub": "alice"},
                                 separators=(",", ":")).encode())
    msg = f"{header}.{payload}"
    weak = J._b64e(hmac.new(b"secret", msg.encode(), hashlib.sha256).digest())
    strong = J._b64e(hmac.new(b"a-very-long-random-secret-32chars!!",
                              msg.encode(), hashlib.sha256).digest())
    return (J.weak_secret(f"{msg}.{weak}") == "secret"
            and J.weak_secret(f"{msg}.{strong}") is None)


def make_confused():
    """Generate an RSA key, a public PEM, and an HS256 token signed with it."""
    global CONFUSED, PUBLIC_PEM_PATH, PUBLIC_PEM_BYTES
    import hashlib
    import hmac
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    fd, path = tempfile.mkstemp(suffix=".pem")
    os.close(fd)
    with open(path, "wb") as fh:
        fh.write(pem)
    header = J._b64e(json.dumps({"alg": "HS256", "typ": "JWT"},
                                separators=(",", ":")).encode())
    payload = J._b64e(json.dumps({"sub": "alice", "role": "user"},
                                 separators=(",", ":")).encode())
    msg = f"{header}.{payload}"
    sig = J._b64e(hmac.new(pem, msg.encode(), hashlib.sha256).digest())
    CONFUSED = f"{msg}.{sig}"
    PUBLIC_PEM_PATH = path
    PUBLIC_PEM_BYTES = pem
    return path


def main():
    key_path = make_confused()
    weak_ok = weak_secret()
    print(f"[{'PASS' if weak_ok else 'FAIL'}] weak HMAC secret detection")
    results = [
        run_case("fixed: only the exact token accepted -> 0", "fixed",
                 lambda c: len(c) == 0),
        run_case("vuln: forged tokens accepted -> CRITICAL", "vulnerable",
                 lambda c: any(f["severity"] == "CRITICAL"
                               and "JWT accepted" in f["title"] for f in c)
                 and any(f.get("artifact", {}).get("type") == "jwt"
                         for f in c)),
        run_case("confused: HS256 token signed with RSA public key -> CRITICAL",
                 "confused",
                 lambda c: any(f["severity"] == "CRITICAL"
                               and "algorithm confusion" in f["title"] for f in c),
                 extra={"public_key": key_path}),
        weak_ok,
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
