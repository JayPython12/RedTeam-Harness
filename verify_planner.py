#!/usr/bin/env python3
"""Behavioural tests for deterministic hint routing."""
import sys

sys.path.insert(0, ".")
import planner


def top(hint, limit=3):
    return [item["module"] for item in planner.route(hint, limit=limit)]


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def main():
    results = []
    results.append(check(
        "websocket authz -> websocket + authz",
        {"websocket", "authz"} <= set(top("test websocket authorization bypass"))))
    results.append(check(
        "database signals -> database",
        top("exposed redis and elasticsearch")[0] == "database"))
    results.append(check(
        "graphql introspection -> graphql_authz",
        "graphql_authz" in top("graphql introspection and batching")))
    results.append(check(
        "jwt alg none -> jwt_audit",
        top("jwt alg none")[0] == "jwt_audit"))
    results.append(check(
        "next.js middleware -> nextjs_rce",
        top("next.js middleware bypass")[0] == "nextjs_rce"))
    results.append(check(
        "idor -> idor",
        top("idor on invoices")[0] == "idor"))
    results.append(check(
        "oidc/keycloak -> oidc",
        top("keycloak realm discovery")[0] == "oidc"))
    results.append(check(
        "mobile package -> mobile",
        top("android apk exported component")[0] == "mobile"))
    results.append(check(
        "passive recon -> recon_api",
        top("certificate transparency and shodan")[0] == "recon_api"))
    results.append(check(
        "active subdomains -> subdomains",
        top("subdomain brute force")[0] == "subdomains"))
    results.append(check(
        "port scan -> ports",
        top("open port scan nmap")[0] == "ports"))
    results.append(check(
        "tls certificate -> tls",
        top("tls certificate expiry")[0] == "tls"))
    results.append(check(
        "vhost -> vhost",
        top("virtual host header discovery")[0] == "vhost"))
    results.append(check(
        "no match is explicit",
        planner.route("zzzz-not-a-module") == []))
    text, matches = planner.format_plan("exposed redis")
    results.append(check(
        "format_plan prints a module suggestion",
        "--modules database" in text and bool(matches)))
    results.append(check(
        "limit is respected",
        len(planner.route("websocket authorization graphql jwt", limit=2)) == 2))
    import harness
    unknown = sorted(set(planner.HINTS) - set(harness.MODULES))
    results.append(check(f"all hint modules exist (unknown={unknown})",
                         not unknown))

    import subprocess
    proc = subprocess.run(
        [sys.executable, "harness.py", "--plan", "--hint", "exposed redis"],
        capture_output=True, text=True, timeout=60)
    results.append(check("harness --plan prints a plan without a target",
                         proc.returncode == 0 and "database" in proc.stdout))

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
