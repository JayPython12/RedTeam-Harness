import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, ".")
import modules.oidc as O

REALM = "staging-realm"
CANARY = "oidc-canary.invalid"


def b64url(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class OIDCServer:
    """Minimal Keycloak-shaped mock with switchable weaknesses."""

    def __init__(self, weak_redirect=True, weak_cors=True, weak_jwks=True,
                 weak_config=True, weak_logout=False):
        self.weak_redirect = weak_redirect
        self.weak_cors = weak_cors
        self.weak_jwks = weak_jwks
        self.weak_config = weak_config
        self.weak_logout = weak_logout
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body=b"", ctype="text/plain", headers=None):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_HEAD(self):
                self.do_GET()

            def do_GET(self):
                outer.requests.append(self.path)
                parsed = urlparse(self.path)
                path = parsed.path
                if path == "/":
                    location = (f"/realms/{REALM}/protocol/openid-connect/auth"
                                "?client_id=console&response_type=code"
                                "&scope=openid"
                                "&redirect_uri=https%3A%2F%2Fconsole.example"
                                "%2Fapi%2Fauth%2Fcallback")
                    return self._send(302, headers={"Location": location})
                if path.endswith("/.well-known/openid-configuration"):
                    origin = f"http://{self.headers.get('Host')}"
                    cfg = {
                        "issuer": f"{origin}/realms/{REALM}",
                        "authorization_endpoint": f"{origin}/realms/{REALM}/protocol/openid-connect/auth",
                        "token_endpoint": f"{origin}/realms/{REALM}/protocol/openid-connect/token",
                        "userinfo_endpoint": f"{origin}/realms/{REALM}/protocol/openid-connect/userinfo",
                        "jwks_uri": f"{origin}/realms/{REALM}/protocol/openid-connect/certs",
                        "end_session_endpoint": f"{origin}/realms/{REALM}/protocol/openid-connect/logout",
                        "response_types_supported": ["code"],
                        "grant_types_supported": ["authorization_code"],
                        "code_challenge_methods_supported": ["S256"],
                        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                    }
                    if outer.weak_config:
                        cfg.update({
                            "grant_types_supported": ["authorization_code", "implicit", "password"],
                            "code_challenge_methods_supported": [],
                            "response_types_supported": ["code", "token"],
                            "token_endpoint_auth_methods_supported": ["none"],
                            "registration_endpoint": f"{origin}/realms/{REALM}/clients-registrations/openid-connect",
                        })
                    return self._send(200, json.dumps(cfg).encode(), "application/json")
                if path == f"/realms/{REALM}/protocol/openid-connect/auth":
                    query = parse_qs(parsed.query)
                    redirect = (query.get("redirect_uri") or [""])[0]
                    host = urlparse(redirect).netloc
                    if outer.weak_redirect and host == CANARY:
                        return self._send(302, headers={"Location": redirect})
                    return self._send(400, b"Invalid parameter: redirect_uri")
                if path == f"/realms/{REALM}/protocol/openid-connect/logout":
                    query = parse_qs(parsed.query)
                    redirect = (query.get("post_logout_redirect_uri") or [""])[0]
                    host = urlparse(redirect).netloc
                    if outer.weak_logout and host == CANARY:
                        return self._send(302, headers={"Location": redirect})
                    return self._send(400, b"Invalid post_logout_redirect_uri")
                if path == f"/realms/{REALM}/protocol/openid-connect/token":
                    origin = self.headers.get("Origin")
                    if origin and outer.weak_cors:
                        return self._send(200, b'{"access_token":"x"}',
                                          "application/json",
                                          {"Access-Control-Allow-Origin": origin,
                                           "Access-Control-Allow-Credentials": "true"})
                    return self._send(200, b'{"access_token":"x"}', "application/json")
                if path == "/cookie-endpoint":
                    origin = self.headers.get("Origin") or ""
                    return self._send(200, b'{"ok":true}', "application/json",
                                      {"Access-Control-Allow-Origin": origin,
                                       "Access-Control-Allow-Credentials": "true",
                                       "Set-Cookie": "session=abc; Path=/"})
                if path == f"/realms/{REALM}/protocol/openid-connect/userinfo":
                    return self._send(200, b'{"sub":"x"}', "application/json")
                if path == f"/realms/{REALM}/protocol/openid-connect/certs":
                    bits = 1024 if outer.weak_jwks else 2048
                    n = b64url(b"\xff" * (bits // 8))
                    keys = [{"kty": "RSA", "kid": "k1", "use": "sig",
                             "alg": "RS256", "n": n, "e": "AQAB"}]
                    return self._send(200, json.dumps({"keys": keys}).encode(),
                                      "application/json")
                return self._send(404, b"not found")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


def severities(findings):
    return [f["severity"] for f in findings]


def run_case(name, server, expectations):
    O.FINDINGS.clear()
    O.run([server.base], module_timeout=30)
    got = severities(O.FINDINGS)
    ok = True
    for severity, minimum in expectations.items():
        count = got.count(severity)
        passed = count >= minimum
        ok = ok and passed
        print(f"  [{'ok' if passed else 'FAIL'}] {severity} count {count} "
              f"(expected >= {minimum})")
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {got}")
    return ok


results = []

# 1. Weak configuration, accepted redirect, reflected CORS, weak key.
weak = OIDCServer()
results.append(run_case("weak OIDC server", weak, {
    "HIGH": 1,      # redirect_uri (token-endpoint CORS is bearer -> LOW)
    "MEDIUM": 1,    # weak RSA key
    "LOW": 3,       # legacy grants + no PKCE + bearer CORS reflection
}))
print(f"  [{'ok' if any('/realms/' in r for r in weak.requests) else 'FAIL'}] "
      f"realm metadata was discovered via the login redirect")
results.append(any("/realms/" in r for r in weak.requests))

# 2. Cookie-authenticated endpoint with reflected origin is a real HIGH.
O.FINDINGS.clear()
import requests as _requests
O.test_cors(f"{weak.base}/cookie-endpoint", _requests.Session(), "cookie endpoint")
cookie_high = [f for f in O.FINDINGS if f["severity"] == "HIGH"]
print(f"[{'PASS' if cookie_high else 'FAIL'}] cookie-auth CORS reflection fires HIGH")
results.append(bool(cookie_high))
weak.close()

# 2. Safe server: validated redirect_uri, no CORS reflection, strong config.
safe = OIDCServer(weak_redirect=False, weak_cors=False, weak_jwks=False,
                  weak_config=False)
results.append(run_case("safe OIDC server", safe, {"HIGH": 0, "MEDIUM": 0}))
safe.close()

# 3. Redirect validated, logout redirect not validated.
logout = OIDCServer(weak_redirect=False, weak_cors=False, weak_jwks=False,
                    weak_config=False, weak_logout=True)
O.FINDINGS.clear()
O.test_redirect_uri(
    {"authorization_endpoint":
        f"{logout.base}/realms/{REALM}/protocol/openid-connect/auth",
     "end_session_endpoint":
        f"{logout.base}/realms/{REALM}/protocol/openid-connect/logout"},
    f"{logout.base}", {"client_id": "console"},
    __import__("requests").Session())
logout_ok = any("post_logout_redirect_uri" in f["title"] for f in O.FINDINGS)
print(f"[{'PASS' if logout_ok else 'FAIL'}] post_logout_redirect_uri canary fires")
results.append(logout_ok)
logout.close()

print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
sys.exit(0 if all(results) else 1)
