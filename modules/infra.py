#!/usr/bin/env python3
"""
infra.py - Infrastructure Recon & Misconfiguration Module

Covers:
- Subdomain takeover (CNAME → unclaimed service fingerprinting)
- S3 / GCS / Azure Blob public misconfiguration
- Exposed config/secret files (.env, .git, appsettings.json, etc.)
- Security header audit (HSTS, CSP, X-Frame-Options, CORS, etc.)
- TLS/SSL configuration weaknesses
- DNS misconfigurations (SPF, DMARC, dangling records)
- Directory listing detection
- Backup/archive file discovery
- Kubernetes / Docker API exposure
- WebSocket security
"""

import requests
import socket
import ssl
import json
import sys
import re
import ipaddress
try:
    import dns.resolver
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False
from urllib.parse import urljoin, urlparse
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()

FINDINGS = []

def finding(severity, title, url, detail, evidence=""):
    f = {"module": "infra", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": evidence[:500]}
    FINDINGS.append(f)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m",
             "INFO": "\033[0;37m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   {url}")
    if evidence:
        print(f"   {evidence[:150]}")


# ─────────────────────────────────────────────────────────
# Subdomain Takeover
# ─────────────────────────────────────────────────────────

# Fingerprints for unclaimed services (can-i-take-over-xyz list subset)
TAKEOVER_FINGERPRINTS = {
    "github.io":          ["There isn't a GitHub Pages site here"],
    "amazonaws.com":      ["NoSuchBucket", "The specified bucket does not exist"],
    "s3.amazonaws.com":   ["NoSuchBucket", "The specified bucket does not exist"],
    "heroku.com":         ["No such app", "herokucdn.com/error-pages/no-such-app"],
    "azurewebsites.net":  ["404 Web Site not found"],
    "cloudfront.net":     ["Bad request", "The request could not be satisfied"],
    "fastly.net":         ["Fastly error: unknown domain"],
    "shopify.com":        ["Sorry, this shop is currently unavailable"],
    "zendesk.com":        ["Help Center Closed"],
    "wpengine.com":       ["The site you were looking for couldn't be found"],
    "bitbucket.io":       ["Repository not found"],
    "ghost.io":           ["The thing you were looking for is no longer here"],
    "surge.sh":           ["project not found"],
    "netlify.app":        ["Not found", "netlify"],
    "pantheonsite.io":    ["The gods are wise"],
    "readme.io":          ["Project doesnt exist"],
    "statuspage.io":      ["page not found"],
    "tumblr.com":         ["There's nothing here"],
    "unbounce.com":       ["The requested URL was not found on this server"],
    "smugmug.com":        ["Page Not Found"],
    "fly.io":             ["404 Not Found"],
}

def check_subdomain_takeover(subdomain: str) -> Optional[Dict]:
    """Check if a subdomain has a dangling CNAME pointing to unclaimed service."""
    result = None
    try:
        # Resolve CNAME chain
        cname_target = None
        try:
            answers = dns.resolver.resolve(subdomain, "CNAME")
            cname_target = str(answers[0].target).rstrip(".")
        except (dns.exception.DNSException, Exception):
            pass

        if not cname_target:
            return None

        # Check if CNAME target matches known takeover services
        for service_domain, fingerprints in TAKEOVER_FINGERPRINTS.items():
            if service_domain in cname_target:
                # Probe the subdomain for the error fingerprint
                for scheme in ["https", "http"]:
                    try:
                        r = requests.get(f"{scheme}://{subdomain}", verify=False,
                                         timeout=10, allow_redirects=True)
                        for fp in fingerprints:
                            if fp.lower() in r.text.lower():
                                return {
                                    "subdomain": subdomain,
                                    "cname": cname_target,
                                    "service": service_domain,
                                    "fingerprint": fp,
                                    "url": f"{scheme}://{subdomain}",
                                }
                        break
                    except Exception:
                        pass
    except Exception:
        pass
    return result


def bulk_takeover_check(subdomains: List[str]):
    """Check a list of subdomains for takeover potential."""
    print(f"\033[1;35m[*] Subdomain takeover check ({len(subdomains)} subdomains)\033[0m")
    with ThreadPoolExecutor(max_workers=30) as executor:
        futures = {executor.submit(check_subdomain_takeover, sub): sub
                   for sub in subdomains}
        for future in as_completed(futures):
            result = future.result()
            if result:
                finding("CRITICAL", f"Subdomain takeover: {result['subdomain']}",
                        result["url"],
                        f"CNAME → {result['cname']} ({result['service']})",
                        f"Fingerprint: {result['fingerprint']}")


# ─────────────────────────────────────────────────────────
# S3 / Cloud Storage Misconfiguration
# ─────────────────────────────────────────────────────────

def check_s3_bucket(bucket_name: str, session: requests.Session):
    """Test S3 bucket for public read/write/list."""
    urls = [
        f"https://{bucket_name}.s3.amazonaws.com/",
        f"https://s3.amazonaws.com/{bucket_name}/",
        f"https://{bucket_name}.s3.us-east-1.amazonaws.com/",
    ]
    for url in urls:
        try:
            r = session.get(url, verify=False, timeout=8)
            if r.status_code == 200 and "<ListBucketResult" in r.text:
                finding("CRITICAL", f"S3 bucket publicly listable: {bucket_name}",
                        url, "Bucket allows unauthenticated listing", r.text[:500])
                return

            if r.status_code == 403:
                finding("LOW", f"S3 bucket exists but access denied: {bucket_name}",
                        url, "Bucket exists — verify no public objects", "")
            elif r.status_code == 200:
                finding("HIGH", f"S3 bucket publicly accessible: {bucket_name}",
                        url, "Unauthenticated read access", r.text[:300])
        except Exception:
            pass


def enumerate_s3_buckets(domain: str, session: requests.Session):
    """Enumerate likely S3 bucket names for a domain."""
    base = domain.split(".")[0]  # e.g. "acme" from "acme.com"
    patterns = [
        base, f"{base}-prod", f"{base}-dev", f"{base}-staging",
        f"{base}-backup", f"{base}-assets", f"{base}-static",
        f"{base}-data", f"{base}-uploads", f"{base}-media",
        f"{base}-logs", f"{base}-archive", f"{base}-private",
        f"{base}-public", f"{base}-internal",
        f"www-{base}", f"api-{base}", f"cdn-{base}",
    ]
    print(f"\033[1;35m[*] S3 bucket enumeration for {domain}\033[0m")
    with ThreadPoolExecutor(max_workers=10) as ex:
        list(ex.map(lambda b: check_s3_bucket(b, session), patterns))


# ─────────────────────────────────────────────────────────
# Exposed Config/Secret Files
# ─────────────────────────────────────────────────────────

SENSITIVE_PATHS = [
    # Secrets & config
    "/.env", "/.env.local", "/.env.production", "/.env.dev",
    "/.env.backup", "/.env.example",
    "/config.json", "/config.yml", "/config.yaml",
    "/appsettings.json", "/appsettings.Development.json",
    "/application.yml", "/application.properties",
    "/secrets.json", "/secrets.yml",
    "/database.yml", "/database.json",
    "/wp-config.php", "/wp-config.php.bak",
    "/.aws/credentials", "/credentials.json",
    "/service-account.json", "/gcp-credentials.json",
    "/docker-compose.yml", "/docker-compose.yaml",
    "/Dockerfile",
    # Git exposure
    "/.git/config", "/.git/HEAD", "/.git/COMMIT_EDITMSG",
    "/.git/refs/heads/main", "/.git/refs/heads/master",
    # Build artifacts
    "/package.json", "/yarn.lock", "/package-lock.json",
    "/.npmrc", "/.yarnrc",
    "/composer.json", "/composer.lock",
    "/Gemfile", "/Gemfile.lock",
    "/requirements.txt", "/Pipfile",
    # Logs
    "/logs/", "/log/", "/error.log", "/access.log",
    "/debug.log", "/app.log",
    # Backups
    "/backup.sql", "/dump.sql", "/backup.zip",
    "/db.sqlite", "/database.sqlite", "/db.sqlite3",
    "/.DS_Store",
    "/web.config", "/web.config.bak",
    "/.htpasswd", "/.htaccess",
    # Framework debug
    "/phpinfo.php", "/info.php", "/test.php",
    "/server-status", "/server-info",
    "/_profiler", "/_profiler/phpinfo",
    "/__debug__", "/debug/default/view",
    # API docs
    "/swagger.json", "/swagger.yaml",
    "/openapi.json", "/openapi.yaml",
    "/api.json", "/api/swagger.json",
    "/v1/api-docs", "/v2/api-docs",
    # Kubernetes / cloud
    "/api/v1", "/apis",
    "/.well-known/security.txt",
    "/robots.txt", "/sitemap.xml",
]

SENSITIVE_CONTENT_PATTERNS = {
    r"DB_PASSWORD\s*=\s*\S+":           ("CRITICAL", "Database password in .env"),
    r"SECRET_KEY\s*=\s*\S+":            ("CRITICAL", "Secret key in config"),
    r"AWS_SECRET_ACCESS_KEY\s*=\s*\S+": ("CRITICAL", "AWS secret key"),
    r"private_key.*-----BEGIN":         ("CRITICAL", "Private key in file"),
    r"password\s*[:=]\s*\S+":           ("HIGH", "Password in config"),
    r"api[_-]?key\s*[:=]\s*\S+":        ("HIGH", "API key in config"),
    r"\[credential\]":                   ("HIGH", "Git credentials file"),
    r"phpinfo\(\)":                      ("HIGH", "phpinfo() exposed"),
    r"<key>AKIA[0-9A-Z]{16}</key>":     ("CRITICAL", "AWS access key ID"),
}

def check_exposed_files(base_url: str, session: requests.Session):
    """Check for exposed sensitive files and config."""
    print(f"\033[1;35m[*] Exposed file scan: {base_url}\033[0m")
    for path in SENSITIVE_PATHS:
        url = urljoin(base_url, path)
        try:
            r = session.get(url, verify=False, timeout=8, allow_redirects=False)
            if r.status_code not in [200, 206]:
                continue

            body = r.text
            # Check content for sensitive patterns
            for pattern, (sev, label) in SENSITIVE_CONTENT_PATTERNS.items():
                if re.search(pattern, body, re.IGNORECASE):
                    finding(sev, f"{label}: {path}",
                            url, pattern, body[:400])
                    break
            else:
                # Still flag if file is non-empty and shouldn't be public
                if len(body) > 20 and path not in ["/robots.txt", "/sitemap.xml",
                                                     "/.well-known/security.txt"]:
                    sev = "HIGH" if any(x in path for x in [
                        ".env", ".git", "config", "secret", "credential",
                        "password", "backup", "dump", ".sqlite"
                    ]) else "MEDIUM"
                    finding(sev, f"Sensitive file exposed: {path}",
                            url, f"HTTP 200 — file should not be public", body[:200])
        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# Security Header Audit
# ─────────────────────────────────────────────────────────

REQUIRED_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "HIGH",
        "note": "Missing HSTS — HTTPS not enforced; downgrade attacks possible",
        "check": lambda v: "max-age" in v.lower(),
    },
    "Content-Security-Policy": {
        "severity": "MEDIUM",
        "note": "Missing CSP — XSS mitigation weakened",
        "check": lambda v: len(v) > 10,
    },
    "X-Content-Type-Options": {
        "severity": "LOW",
        "note": "Missing X-Content-Type-Options: nosniff",
        "check": lambda v: "nosniff" in v.lower(),
    },
    "X-Frame-Options": {
        "severity": "LOW",
        "note": "Missing X-Frame-Options — clickjacking risk",
        "check": lambda v: v.lower() in ["deny", "sameorigin"],
    },
    "Referrer-Policy": {
        "severity": "LOW",
        "note": "Missing Referrer-Policy",
        "check": lambda v: len(v) > 0,
    },
    "Permissions-Policy": {
        "severity": "LOW",
        "note": "Missing Permissions-Policy (Feature-Policy)",
        "check": lambda v: len(v) > 0,
    },
}

DANGEROUS_HEADERS = {
    "X-Powered-By":    ("INFO", "Server technology disclosed"),
    "Server":          ("INFO", "Web server version disclosed"),
    "X-AspNet-Version": ("INFO", "ASP.NET version disclosed"),
    "X-AspNetMvc-Version": ("INFO", "ASP.NET MVC version disclosed"),
}

def audit_security_headers(url: str, session: requests.Session):
    """Audit HTTP security headers."""
    try:
        r = session.get(url, verify=False, timeout=10)
        headers = r.headers

        for header, cfg in REQUIRED_HEADERS.items():
            val = headers.get(header, "")
            if not val or not cfg["check"](val):
                finding(cfg["severity"], f"Missing/weak header: {header}",
                        url, cfg["note"],
                        f"Value: '{val or 'absent'}'")

        for header, (sev, note) in DANGEROUS_HEADERS.items():
            val = headers.get(header, "")
            if val:
                finding(sev, f"Information disclosure: {header}",
                        url, note, f"Value: {val}")

        # Check CSP quality
        csp = headers.get("Content-Security-Policy", "")
        if csp:
            if "unsafe-inline" in csp.lower():
                finding("MEDIUM", "CSP allows 'unsafe-inline' — XSS mitigation weakened",
                        url, "CSP contains unsafe-inline", csp[:200])
            if "unsafe-eval" in csp.lower():
                finding("MEDIUM", "CSP allows 'unsafe-eval' — XSS mitigation weakened",
                        url, "CSP contains unsafe-eval", csp[:200])
            if "'*'" in csp or "* " in csp:
                finding("MEDIUM", "CSP wildcard source (*) — overly permissive",
                        url, "Wildcard in CSP", csp[:200])
    except Exception:
        pass


# ─────────────────────────────────────────────────────────
# DNS Misconfiguration (SPF, DMARC)
# ─────────────────────────────────────────────────────────

def check_dns_security(domain: str):
    """Check SPF, DMARC, DNSSEC, zone transfer."""
    host = domain.split(":")[0].strip("[]")
    try:
        ipaddress.ip_address(host)
        print(f"\033[1;35m[*] DNS security check: {host} — skipped (IP literal)\033[0m")
        return
    except ValueError:
        pass
    if host == "localhost" or host.replace(".", "").isdigit():
        return
    print(f"\033[1;35m[*] DNS security check: {domain}\033[0m")

    # SPF
    spf_found = False
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt = str(rdata)
            if "v=spf1" in txt.lower():
                spf_found = True
                if "+all" in txt:
                    finding("HIGH", "SPF allows all (+all) — email spoofing risk",
                            domain, "SPF record ends with +all", txt)
                elif "~all" in txt:
                    finding("LOW", "SPF uses softfail (~all) — recommend -all",
                            domain, "SPF ends with ~all", txt)
        if not spf_found:
            finding("HIGH", "Missing SPF record — email spoofing possible",
                    domain, "No TXT record with v=spf1", "")
    except Exception:
        finding("MEDIUM", "Could not resolve SPF TXT record",
                domain, "DNS resolution failed", "")

    # DMARC
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        dmarc_found = any("v=DMARC1" in str(r) for r in answers)
        if not dmarc_found:
            finding("HIGH", "Missing DMARC record — email spoofing possible",
                    domain, "No _dmarc TXT record", "")
        else:
            for rdata in answers:
                txt = str(rdata)
                if "p=none" in txt.lower():
                    finding("MEDIUM", "DMARC policy is 'none' — no enforcement",
                            domain, "DMARC p=none — upgrade to p=quarantine/reject", txt)
    except Exception:
        finding("MEDIUM", "Missing DMARC record (_dmarc.domain not found)",
                domain, "No DMARC policy", "")

    # Zone transfer attempt
    try:
        ns_answers = dns.resolver.resolve(domain, "NS")
        for ns_rdata in ns_answers:
            ns = str(ns_rdata.target)
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=5))
                if z:
                    names = list(z.nodes.keys())
                    finding("CRITICAL", f"DNS zone transfer allowed from {ns}",
                            domain, f"Exposed {len(names)} DNS records",
                            str(names[:20]))
            except Exception:
                pass
    except Exception:
        pass


# ─────────────────────────────────────────────────────────
# TLS/SSL Weaknesses
# ─────────────────────────────────────────────────────────

WEAK_CIPHERS = ["RC4", "3DES", "DES", "NULL", "EXPORT", "ANON"]
DEPRECATED_PROTOCOLS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]

def check_tls(hostname: str, port: int = 443):
    """Check TLS configuration for weaknesses."""
    print(f"\033[1;35m[*] TLS check: {hostname}:{port}\033[0m")
    try:
        # Check certificate validity
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()
                cipher = ssock.cipher()

                # Protocol version
                if protocol in DEPRECATED_PROTOCOLS:
                    finding("HIGH", f"Deprecated TLS version: {protocol}",
                            hostname, f"Server negotiated {protocol}", "")

                # Cipher strength
                cipher_name = cipher[0] if cipher else ""
                for weak in WEAK_CIPHERS:
                    if weak in cipher_name.upper():
                        finding("HIGH", f"Weak cipher: {cipher_name}",
                                hostname, f"Cipher {cipher_name} is weak", "")
                        break

                # Certificate expiry
                import datetime
                not_after = cert.get("notAfter", "")
                if not_after:
                    exp = ssl.cert_time_to_seconds(not_after)
                    days_left = (exp - datetime.datetime.utcnow().timestamp()) / 86400
                    if days_left < 14:
                        finding("HIGH", f"Certificate expires in {int(days_left)} days",
                                hostname, f"Cert expiry: {not_after}", "")
                    elif days_left < 30:
                        finding("MEDIUM", f"Certificate expiring soon ({int(days_left)} days)",
                                hostname, f"Cert expiry: {not_after}", "")

    except ssl.SSLCertVerificationError as e:
        finding("HIGH", f"TLS certificate validation failed",
                hostname, str(e), "")
    except Exception:
        pass

    # Try deprecated protocols explicitly (may fail — that's good)
    for proto_ver in [ssl.PROTOCOL_TLSv1_2]:
        try:
            ctx_weak = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_weak.check_hostname = False
            ctx_weak.verify_mode = ssl.CERT_NONE
            ctx_weak.minimum_version = ssl.TLSVersion.TLSv1
            ctx_weak.maximum_version = ssl.TLSVersion.TLSv1
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with ctx_weak.wrap_socket(sock) as ssock:
                    finding("HIGH", "TLSv1.0 accepted by server",
                            hostname, "Server supports deprecated TLSv1.0", "")
        except Exception:
            pass  # TLSv1.0 rejected — good


# ─────────────────────────────────────────────────────────
# Directory Listing & Backup Files
# ─────────────────────────────────────────────────────────

BACKUP_EXTENSIONS = [
    ".bak", ".backup", ".old", ".orig", ".copy", ".tmp",
    ".swp", "~", ".save", ".1", ".2",
]

DIRECTORY_LISTING_PATHS = [
    "/", "/images/", "/uploads/", "/static/", "/files/",
    "/assets/", "/docs/", "/backup/", "/log/", "/logs/",
    "/media/", "/downloads/", "/export/",
]

def check_directory_listing(base_url: str, session: requests.Session):
    """Check for open directory listing."""
    for path in DIRECTORY_LISTING_PATHS:
        url = urljoin(base_url, path)
        try:
            r = session.get(url, verify=False, timeout=8)
            if r.status_code == 200:
                indicators = ["Index of /", "Directory listing for",
                              "<a href=\"../\">", "Parent Directory"]
                for ind in indicators:
                    if ind.lower() in r.text.lower():
                        finding("HIGH", f"Directory listing enabled: {path}",
                                url, "Server exposes directory contents", r.text[:300])
                        break
        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# WebSocket Security Check
# ─────────────────────────────────────────────────────────

def check_websocket_security(base_url: str, session: requests.Session):
    """Check for WebSocket endpoints and their security."""
    # Look for WS endpoints in the page source
    try:
        r = session.get(base_url, verify=False, timeout=10)
        ws_urls = re.findall(r'["\']wss?://([^"\']+)["\']', r.text)
        ws_paths = re.findall(r'WebSocket\(["\']([^"\']+)["\']', r.text)

        for ws in ws_urls + ws_paths:
            print(f"   \033[0;33m[WS]\033[0m Found WebSocket: {ws}")
            # Check if WS endpoint has CSWSH potential
            # (actual WS testing requires websocket-client lib)
            if "token" not in ws.lower() and "auth" not in ws.lower():
                finding("MEDIUM", f"WebSocket endpoint may lack auth: {ws}",
                        base_url, "No token/auth visible in WS URL",
                        "Test manually: connect without Origin or auth header")
    except Exception:
        pass


# ─────────────────────────────────────────────────────────
# Main runner
# ─────────────────────────────────────────────────────────

def run(targets: List[str], subdomains: List[str] = None, auth_token: str = None):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    for target in targets:
        ok, reason = probe_reachable(session, target)
        if not ok:
            unreachable_report(__name__, target, reason)
            continue

        print(f"\n\033[1;35m[*] Infra → {target}\033[0m")
        parsed = urlparse(target)
        hostname = parsed.netloc or parsed.path
        domain = ".".join(hostname.split(".")[-2:])  # base domain

        # File/config exposure
        check_exposed_files(target, session)
        # Security headers
        audit_security_headers(target, session)
        # Directory listing
        check_directory_listing(target, session)
        # S3 enum
        enumerate_s3_buckets(domain, session)
        # DNS checks
        check_dns_security(domain)
        # TLS
        if parsed.scheme == "https" or not parsed.scheme:
            check_tls(hostname)
        # WebSocket
        check_websocket_security(target, session)

    # Subdomain takeover
    if subdomains:
        bulk_takeover_check(subdomains)

    return FINDINGS


if __name__ == "__main__":
    targets = sys.argv[1:] or ["http://localhost:8080"]
    results = run(targets)
    print(f"\n[+] {len(results)} findings")
