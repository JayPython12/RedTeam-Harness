#!/usr/bin/env python3
"""
planner.py - deterministic module routing for a task hint.

Inspired by the routing idea in RedCat (hint -> one primary technique), but
implemented clean-room against this harness's own module catalog. It performs
no network traffic; it only scores the words in a hint against per-module
signals and prints the best matches.

Usage:
  python3 planner.py --hint "exposed redis and elasticsearch"
  python3 planner.py --hint "graphql introspection" --json

In the harness:
  python3 harness.py ... --hint "websocket authz" --plan
  python3 harness.py ... --hint "exposed redis" --modules auto
"""
from __future__ import annotations

import argparse
import json
import re
import sys


# Module -> signal words/phrases. Keep this aligned with harness.MODULES.
HINTS = {
    "database": ["database", "datastore", "redis", "mongodb", "mongo",
                 "elasticsearch", "elastic", "couchdb", "memcached",
                 "mysql", "postgres", "postgresql", "mssql", "sql server",
                 "exposed port", "unauth datastore"],
    "authz": ["authz", "authorization", "bola", "bfla", "access control",
              "cross-tenant", "cross tenant", "permission", "role"],
    "idor": ["idor", "insecure direct object", "object id", "id enumeration",
             "sequential id", "uuid enumeration"],
    "jwt_audit": ["jwt", "json web token", "alg none", "kid", "jku",
                  "token tamper", "claim tamper"],
    "oauth": ["oauth", "saml", "sso", "pkce", "state fixation", "xsw"],
    "oauth_flow": ["oauth flow", "redirect_uri", "redirect uri", "code exchange",
                   "authorization code"],
    "oidc": ["oidc", "openid", "keycloak", "realm", "well-known",
             "jwks", "identity provider", "idp"],
    "websocket": ["websocket", "ws", "socket.io", "cswsh", "upgrade"],
    "graphql_authz": ["graphql", "introspection", "graphql authz",
                      "field-level", "field level"],
    "api_advanced": ["graphql batch", "batching", "bopla", "mass assignment",
                     "http parameter pollution", "hpp", "rate limit"],
    "cache_poison": ["cache poison", "cache poisoning", "web cache",
                     "cache deception", "varnish", "cdn cache", "x-cache"],
    "nextjs_rce": ["nextjs", "next.js", "react2shell", "server action",
                   "app router", "rsc", "middleware bypass"],
    "desync": ["desync", "request smuggling", "cl.te", "te.cl", "cl.0",
               "http smuggling"],
    "protocol": ["grpc", "grpc-web", "http/2", "http2", "webdav", "smtp",
                 "jsonp", "json interop"],
    "ssrf": ["ssrf", "server side request", "url fetch", "url parameter",
             "localhost bypass", "gopher", "dict"],
    "ssrf_proof": ["ssrf proof", "metadata credentials", "imds", "iam credentials",
                   "cloud metadata extraction"],
    "cloud": ["aws", "azure", "gcp", "kubernetes", "k8s", "docker",
              "container", "imdsv2", "ecs", "lambda"],
    "cloud_id": ["entra", "azure ad", "graph api", "identity inventory",
                 "over-permission", "service principal"],
    "infra": ["subdomain takeover", "s3", "gcs", "bucket", "tls", "dns",
              "exposed file", "security headers"],
    "recon": ["recon", "reconnaissance", "subdomain", "port scan",
              "fingerprint", "asset discovery"],
    "recon_api": ["passive recon", "certificate transparency", "ct logs",
                  "crt.sh", "rdap", "whois", "shodan", "censys",
                  "route53", "asset discovery"],
    "subdomains": ["subdomain brute", "dns brute", "wildcard dns",
                   "subdomain enum", "dns enumeration"],
    "ports": ["port scan", "tcp scan", "open port", "service banner",
              "nmap", "port enumeration"],
    "tls": ["tls", "ssl", "certificate", "cert", "san", "expiry",
            "cipher", "https certificate"],
    "vhost": ["vhost", "virtual host", "host header", "shared hosting",
              "host-header"],
    "mobile": ["apk", "ipa", "android", "ios", "mobile app", "manifest",
               "exported component", "frida", "mobile package"],
    "discovery": ["discovery", "mutation fuzz", "endpoint fuzz", "anomaly"],
    "paths": ["path discovery", "wordlist", "directory brute", "api paths"],
    "openapi_drive": ["openapi", "swagger", "schema-driven", "schema driven"],
    "shadow_api": ["shadow api", "zombie api", "legacy api", "spec diff"],
    "coverage_fuzz": ["coverage fuzz", "coverage-guided", "signature corpus"],
    "cors": ["cors", "cross-origin", "access-control-allow-origin"],
    "csrf": ["csrf", "cross-site request", "forged origin", "form token"],
    "xss": ["xss", "cross-site scripting", "blind xss", "stored xss"],
    "xss_context": ["xss context", "reflection context", "html context"],
    "xss_multi": ["xss multi", "multi reflection", "hpp xss"],
    "dom_xss": ["dom xss", "dom-based", "innerhtml", "hash sink"],
    "upload_xss": ["upload xss", "svg xss", "filename xss"],
    "csp": ["csp", "content-security-policy", "content security policy"],
    "injection": ["injection", "xxe", "ssti", "path traversal", "crlf",
                  "host header", "xpath"],
    "sqli": ["sqli", "sql injection", "union select", "sqlmap"],
    "cmd_injection": ["command injection", "os command", "rce", "latex injection"],
    "deser": ["deserialization", "deserialisation", "pickle", "fastjson",
              "viewstate", "ysoserial"],
    "fileupload": ["file upload", "upload bypass", "polyglot", "zip slip",
                   "imagetragick"],
    "wordpress": ["wordpress", "wp", "xmlrpc", "woocommerce"],
    "framework": ["spring", "actuator", "laravel", "django", "rails",
                  "struts", "log4shell", "drupal"],
    "creds": ["credentials", "secrets", "env file", "source map", ".git",
              "backup file", "admin panel"],
    "race": ["race condition", "toctou", "smuggling race"],
    "race_engine": ["race engine", "double spend", "concurrency", "barrier"],
    "flow_engine": ["business flow", "workflow", "state machine", "skip step"],
    "bizlogic": ["business logic", "price tamper", "negative amount", "otp",
                 "coupon", "refund"],
    "objects": ["object factory", "create object", "owner tester", "crud authz"],
    "agent_binding": ["agent binding", "signer", "replay", "eip-712",
                      "wallet signature"],
    "defi": ["defi", "web3", "ethereum", "solidity", "smart contract",
             "rpc", "oracle", "flash loan"],
    "defi_adv": ["proxy upgrade", "permit", "multicall", "bridge",
                 "reentrancy"],
    "defi_poc": ["foundry", "fork test", "defi poc", "exploit poc"],
    "ai": ["llm", "prompt injection", "rag", "model listing", "ai app",
           "chatbot"],
    "dep_confusion": ["dependency confusion", "package squatting", "npm",
                      "pypi", "private package"],
    "waf": ["waf", "web application firewall", "payload bypass"],
    "captcha": ["captcha", "bot protection", "replay token"],
}

# Phrases that should favour a narrower module over a broad one.
SPECIFICITY_BONUS = {
    "ssrf_proof": 2,
    "graphql_authz": 2,
    "oidc": 2,
    "oauth_flow": 1,
    "jwt_audit": 1,
    "race_engine": 1,
    "flow_engine": 1,
    "xss_context": 1,
    "xss_multi": 1,
    "dom_xss": 1,
    "upload_xss": 1,
    "defi_poc": 2,
    "cloud_id": 1,
    "recon_api": 1,
    "subdomains": 1,
    "ports": 1,
    "tls": 1,
    "vhost": 1,
    "mobile": 1,
}


def _hint_text(hint):
    text = str(hint or "").lower()
    return re.sub(r"\s+", " ", text).strip()


def _matches(text, keyword):
    if " " in keyword or "." in keyword or "-" in keyword:
        return keyword in text
    return re.search(rf"(?<![a-z0-9_]){re.escape(keyword)}(?![a-z0-9_])",
                     text) is not None


def score(hint):
    text = _hint_text(hint)
    results = []
    for module, keywords in HINTS.items():
        matched = []
        points = 0
        for keyword in keywords:
            if _matches(text, keyword):
                matched.append(keyword)
                points += 4 if (" " in keyword or "." in keyword) else 1
        if module.replace("_", " ") in text:
            points += 2
        points += SPECIFICITY_BONUS.get(module, 0) if matched else 0
        if points:
            results.append({"module": module, "score": points,
                            "matched": matched})
    results.sort(key=lambda item: (-item["score"], item["module"]))
    return results


def route(hint, limit=3):
    """Return up to ``limit`` modules with score and matched signals."""
    return score(hint)[:max(1, int(limit))]


def format_plan(hint, limit=3):
    matches = route(hint, limit=limit)
    lines = [f"[PLAN] hint: {hint}"]
    if not matches:
        lines.append("  no module matched; use --modules <name> or "
                     "--modules all")
        return "\n".join(lines), []
    for index, item in enumerate(matches, 1):
        why = ", ".join(item["matched"][:6])
        lines.append(f"  {index}. {item['module']} (score {item['score']}) "
                     f"— {why}")
    lines.append("  suggested: --modules " +
                 ",".join(item["module"] for item in matches))
    return "\n".join(lines), matches


def main(argv=None):
    parser = argparse.ArgumentParser(description="Route a task hint to modules")
    parser.add_argument("--hint", required=True)
    parser.add_argument("--limit", type=int, default=3)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    text, matches = format_plan(args.hint, args.limit)
    if args.json:
        print(json.dumps({"hint": args.hint, "matches": matches}, indent=2))
    else:
        print(text)
    return 0 if matches else 2


if __name__ == "__main__":
    sys.exit(main())
