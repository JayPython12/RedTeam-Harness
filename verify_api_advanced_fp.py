#!/usr/bin/env python3
"""api_advanced BFLA must ignore HTML catch-alls and observability endpoints."""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.api_advanced as A


class Resp:
    def __init__(self, status, text, ctype="application/json"):
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": ctype}


class Sess:
    def __init__(self, routes=None):
        self.routes = routes or {}

    def get(self, url, **kwargs):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        path = path.split("?")[0]
        return self.routes.get(path, Resp(404, "", "text/plain"))


def main():
    captured = []
    A.finding = lambda *args: captured.append(args)
    ok = []

    # An HTML admin/login page with the words "admin" and "password" is not
    # proof of unauthenticated admin access.
    html = Sess({"/admin": Resp(200, "<html>admin user password</html>",
                                "text/html")})
    A.test_broken_function_auth("http://x", html, user_session=None)
    ok.append(not captured)
    print(f"[{'PASS' if ok[-1] else 'FAIL'}] HTML admin page is not a finding")

    # Observability endpoints are handled elsewhere and must not be relabeled
    # as admin access.
    metrics = Sess({"/metrics": Resp(200, "# HELP token 1", "text/plain")})
    A.test_broken_function_auth("http://x", metrics, user_session=None)
    ok.append(not captured)
    print(f"[{'PASS' if ok[-1] else 'FAIL'}] /metrics is not admin access")

    # A JSON admin endpoint reachable without auth is still a real finding.
    admin = Sess({"/api/admin/users": Resp(
        200, '{"users":["a","b"],"token":"x","settings":{"debug":true}}', "application/json")})
    A.test_broken_function_auth("http://x", admin, user_session=None)
    ok.append(any(args[0] == "CRITICAL" and "Unauthenticated admin" in args[1]
                  for args in captured))
    print(f"[{'PASS' if ok[-1] else 'FAIL'}] JSON admin endpoint still fires")

    # BFLA requires a user session; with one it reports HIGH.
    captured.clear()
    user = Sess({"/api/admin/users": Resp(
        200, '{"users":["a","b"],"token":"x","settings":{"debug":true}}', "application/json")})
    A.test_broken_function_auth("http://x", admin, user_session=user)
    ok.append(any(args[0] == "HIGH" and "Broken function auth" in args[1]
                  for args in captured))
    print(f"[{'PASS' if ok[-1] else 'FAIL'}] user-session BFLA still fires")

    print("\nRESULT:", "ALL PASS" if all(ok) else "FAILURES")
    return 0 if all(ok) else 1


if __name__ == "__main__":
    sys.exit(main())
