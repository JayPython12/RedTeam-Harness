#!/usr/bin/env python3
"""
credential_exposure.py - Credential & Secret Exposure Module

Covers:
- Git repository exposure (/.git/HEAD, config, COMMIT_EDITMSG, object dump)
- .env / .env.* file enumeration
- Backup files (*.bak, *.old, *.orig, *.swp, ~)
- Admin panels with default credentials
- JavaScript source map exposure (*.js.map)
- OpenAPI / Swagger endpoint enumeration
- Prometheus /metrics exposure
- Heap dumps / thread dumps / debug endpoints
- Sensitive file enumeration (200+ paths)
- Exposed database admin interfaces
"""

import requests
import sys
import re
import json
import base64
import os
import uuid
import time
from urllib.parse import urljoin
from typing import List

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()

FINDINGS = []


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "credential_exposure", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": evidence[:500]}
    FINDINGS.append(f)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   {url}")
    if evidence:
        print(f"   {evidence[:150]}")


def probe(session, url, **kwargs):
    try:
        return session.get(url, verify=False, timeout=8,
                           allow_redirects=False, **kwargs)
    except Exception:
        return None


def _normalized_body(resp):
    body = re.sub(r"\d+", "N", resp.text or "")
    return body[:600]


def soft_404_control(session, base_url):
    """Fetch a random non-existent path once per base and cache the response.

    SPAs and catch-all routers answer 200 with the same shell for every path,
    which makes naive "status == 200" checks report dozens of fake findings.
    """
    cache = getattr(session, "_soft404_cache", None)
    if cache is None:
        cache = {}
        setattr(session, "_soft404_cache", cache)
    if base_url not in cache:
        cache[base_url] = probe(session, urljoin(base_url, f"/{uuid.uuid4().hex}.txt"))
    return cache[base_url]


def looks_like_html(resp):
    ct = (resp.headers.get("Content-Type") or "").lower()
    head = (resp.text or "").lstrip()[:200].lower()
    return ("text/html" in ct or head.startswith("<!doctype html")
            or head.startswith("<html"))


def is_soft_404(resp, control):
    """True when `resp` looks like the catch-all response `control`."""
    if resp is None or control is None:
        return False
    if resp.status_code != control.status_code:
        return False

    def ctype(x):
        return (x.headers.get("Content-Type") or "").split(";")[0].strip().lower()

    if ctype(resp) != ctype(control):
        return False
    a, b = _normalized_body(resp), _normalized_body(control)
    if not a and not b:
        return True
    if abs(len(resp.text or "") - len(control.text or "")) > max(
            32, int(0.05 * max(1, len(control.text or "")))):
        return False
    return a[:600] == b[:600]


# ─────────────────────────────────────────────────────────
# Git Repository Exposure
# ─────────────────────────────────────────────────────────

GIT_PATHS = [
    "/.git/HEAD",
    "/.git/config",
    "/.git/COMMIT_EDITMSG",
    "/.git/index",
    "/.git/FETCH_HEAD",
    "/.git/logs/HEAD",
    "/.git/refs/heads/main",
    "/.git/refs/heads/master",
    "/.git/refs/remotes/origin/HEAD",
    "/.git/packed-refs",
    "/.git/info/refs",
    "/.git/description",
]

GIT_OBJECT_TEMPLATE = "/.git/objects/{}/{}"


def test_git_exposure(base_url: str, session):
    print(f"\033[1;35m[*] Git exposure: {base_url}\033[0m")
    _git_paths = GIT_PATHS[:4] if QUICK_MODE else GIT_PATHS
    exposed_paths = []
    control = soft_404_control(session, base_url)

    for path in _git_paths:
        url = urljoin(base_url, path)
        r = probe(session, url)
        if not r or r.status_code != 200:
            continue
        if is_soft_404(r, control) or looks_like_html(r):
            continue

        body = r.text
        exposed_paths.append(path)

        if "HEAD" in path and body.strip().startswith("ref:"):
            finding("CRITICAL", "Git repository exposed: /.git/HEAD",
                    url, "Git HEAD reference readable", body[:200])

        elif "config" in path and ("[core]" in body or "url" in body):
            finding("CRITICAL", "Git config exposed: /.git/config",
                    url, "May contain remote URL with credentials", body[:300])
            # Extract remote URLs with embedded credentials
            cred_match = re.findall(r'https?://[^@]+@[^\s]+', body)
            if cred_match:
                finding("CRITICAL", "Git config contains embedded credentials",
                        url, str(cred_match), body[:300])

        elif "COMMIT_EDITMSG" in path:
            finding("HIGH", "Git commit message exposed",
                    url, "May reveal internal code/feature details", body[:200])

        elif "logs/HEAD" in path:
            finding("HIGH", "Git reflog exposed — commit hashes recoverable",
                    url, "Full history reconstructable with git-dumper", body[:200])

    # Try to dump a known object (tree/blob for first commit)
    if exposed_paths:
        # Read HEAD to get ref
        head_url = urljoin(base_url, "/.git/HEAD")
        r = probe(session, head_url)
        if r and r.status_code == 200:
            head = r.text.strip()
            if head.startswith("ref: "):
                ref_path = head[5:]
                ref_url = urljoin(base_url, f"/.git/{ref_path}")
                r2 = probe(session, ref_url)
                if r2 and r2.status_code == 200:
                    commit_hash = r2.text.strip()
                    if re.match(r'^[0-9a-f]{40}$', commit_hash):
                        obj_url = urljoin(base_url,
                                          f"/.git/objects/{commit_hash[:2]}/{commit_hash[2:]}")
                        r3 = probe(session, obj_url)
                        if r3 and r3.status_code == 200:
                            finding("CRITICAL",
                                    "Git objects accessible — full source code dump possible",
                                    obj_url,
                                    "Use git-dumper or gitjacker to recover source",
                                    f"Commit: {commit_hash}")


# ─────────────────────────────────────────────────────────
# .env File Enumeration
# ─────────────────────────────────────────────────────────

ENV_PATHS = [
    "/.env", "/.env.local", "/.env.production", "/.env.prod",
    "/.env.development", "/.env.dev", "/.env.staging",
    "/.env.backup", "/.env.example", "/.env.sample",
    "/.env.old", "/.env.bak", "/.env.1", "/.env.save",
    "/env", "/env.txt", "/.environment",
    "/config/.env", "/app/.env", "/src/.env",
    "/backend/.env", "/api/.env", "/server/.env",
    "/.envrc",
]

ENV_SECRET_PATTERNS = [
    r"DB_PASSWORD\s*=\s*\S+",
    r"DATABASE_URL\s*=\s*\S+",
    r"SECRET_KEY\s*=\s*\S+",
    r"APP_KEY\s*=\s*\S+",
    r"API_KEY\s*=\s*\S+",
    r"AWS_SECRET_ACCESS_KEY\s*=\s*\S+",
    r"AWS_ACCESS_KEY_ID\s*=\s*\S+",
    r"STRIPE_SECRET\s*=\s*\S+",
    r"TWILIO_AUTH_TOKEN\s*=\s*\S+",
    r"SENDGRID_API_KEY\s*=\s*\S+",
    r"PRIVATE_KEY\s*=\s*\S+",
    r"JWT_SECRET\s*=\s*\S+",
    r"REDIS_URL\s*=\s*\S+",
]


def test_env_files(base_url: str, session):
    print(f"\033[1;35m[*] .env file scan: {base_url}\033[0m")
    control = soft_404_control(session, base_url)
    for path in ENV_PATHS:
        url = urljoin(base_url, path)
        r = probe(session, url)
        if not r or r.status_code != 200:
            continue
        if is_soft_404(r, control) or looks_like_html(r):
            continue
        body = r.text
        if len(body) < 10:
            continue

        # Check for env file patterns
        if re.search(r'[A-Z_]+=', body):
            secrets_found = []
            for pat in ENV_SECRET_PATTERNS:
                m = re.search(pat, body, re.IGNORECASE)
                if m:
                    secrets_found.append(m.group()[:80])

            if secrets_found:
                finding("CRITICAL", f"Credentials in {path}",
                        url, f"Secrets: {secrets_found[:3]}", body[:500])
            else:
                finding("HIGH", f"Env file accessible: {path}",
                        url, "May contain configuration/secrets", body[:300])


# ─────────────────────────────────────────────────────────
# Backup Files
# ─────────────────────────────────────────────────────────

BACKUP_EXTENSIONS = [".bak", ".old", ".orig", ".backup", "~", ".save",
                     ".swp", ".swo", ".1", ".copy", ".tmp"]
BACKUP_BASE_FILES = [  # reduced in QUICK_MODE
    "index.php", "config.php", "database.php", "settings.php",
    "db.php", "connect.php", "configuration.php", "app.php",
    "config.js", "config.py", "config.rb", "settings.py",
    "web.config", "app.config", "database.yml", "database.yaml",
    "config.yml", "config.yaml", "secrets.yml", "credentials.yml",
    "wp-config.php", "LocalSettings.php", ".htpasswd",
]


def test_backup_files(base_url: str, session):
    base_files = BACKUP_BASE_FILES[:1] if QUICK_MODE else BACKUP_BASE_FILES
    exts = BACKUP_EXTENSIONS[:4] if QUICK_MODE else BACKUP_EXTENSIONS
    print(f"\033[1;35m[*] Backup file scan: {base_url}\033[0m")
    control = soft_404_control(session, base_url)
    for base_file in base_files:
        for ext in exts:
            paths_to_try = [
                f"/{base_file}{ext}",
                f"/{base_file}.{ext.lstrip('.')}",
            ]
            for path in paths_to_try:
                url = urljoin(base_url, path)
                r = probe(session, url)
                if not r or r.status_code != 200:
                    continue
                if is_soft_404(r, control) or looks_like_html(r):
                    continue
                body = r.text
                if len(body) < 20:
                    continue
                # Check for password/key patterns
                if re.search(r'password|passwd|secret|key|token', body, re.IGNORECASE):
                    finding("CRITICAL", f"Backup file with credentials: {path}",
                            url, f"Backup of {base_file}", body[:500])
                else:
                    finding("MEDIUM", f"Backup file accessible: {path}",
                            url, f"Backup of {base_file}", body[:200])


# ─────────────────────────────────────────────────────────
# Admin Panels + Default Credentials
# ─────────────────────────────────────────────────────────

ADMIN_PANELS = [
    ("/admin",          "Generic admin"),
    ("/admin/",         "Generic admin"),
    ("/administrator",  "Joomla admin"),
    ("/wp-admin",       "WordPress admin"),
    ("/phpmyadmin",     "phpMyAdmin"),
    ("/phpmyadmin/",    "phpMyAdmin"),
    ("/pma",            "phpMyAdmin (pma)"),
    ("/adminer.php",    "Adminer DB admin"),
    ("/adminer",        "Adminer DB admin"),
    ("/jenkins",        "Jenkins CI"),
    ("/jenkins/",       "Jenkins CI"),
    ("/grafana",        "Grafana"),
    ("/grafana/",       "Grafana"),
    ("/kibana",         "Kibana"),
    ("/kibana/",        "Kibana"),
    ("/portainer",      "Portainer"),
    ("/portainer/",     "Portainer"),
    ("/_/",             "Minio console"),
    ("/minio",          "Minio storage"),
    ("/console",        "Generic console"),
    ("/cpanel",         "cPanel"),
    ("/plesk",          "Plesk"),
    ("/webmin",         "Webmin"),
    ("/opentsdb",       "OpenTSDB"),
    ("/solr",           "Apache Solr"),
    ("/solr/admin",     "Apache Solr admin"),
    ("/redash",         "Redash"),
    ("/superset",       "Apache Superset"),
    ("/airflow",        "Apache Airflow"),
    ("/flower",         "Celery Flower"),
    ("/rabbitmq",       "RabbitMQ management"),
    ("/zipkin",         "Zipkin tracing"),
    ("/jaeger",         "Jaeger tracing"),
    ("/kong",           "Kong gateway admin"),
    ("/vault",          "HashiCorp Vault"),
    ("/v1/sys/health",  "HashiCorp Vault health"),
    ("/gitlab",         "GitLab"),
    ("/gogs",           "Gogs git"),
    ("/gitea",          "Gitea"),
]

DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "123456"),
    ("root", "root"), ("root", "password"), ("root", "toor"),
    ("admin", ""), ("administrator", "administrator"),
    ("admin", "admin123"), ("user", "user"),
    ("guest", "guest"), ("test", "test"),
    ("admin", "changeme"), ("admin", "P@ssw0rd"),
]

ADMIN_LOGIN_ENDPOINTS = [
    ("/api/login", "json"),
    ("/login", "form"),
    ("/auth/login", "json"),
    ("/api/auth/login", "json"),
    ("/api/v1/login", "json"),
    ("/api/users/login", "json"),
    ("/admin/login", "form"),
]


def test_admin_default_creds(base_url: str, session):
    print(f"\033[1;35m[*] Admin panels + default creds: {base_url}\033[0m")

    admin_panels = ADMIN_PANELS[:2] if QUICK_MODE else ADMIN_PANELS
    control = soft_404_control(session, base_url)
    for path, label in admin_panels:
        url = urljoin(base_url, path)
        r = probe(session, url)
        if not r:
            continue
        if r.status_code == 200 and is_soft_404(r, control):
            continue
        if r.status_code == 200:
            # A 200 HTML shell is not an admin panel. Require a login form.
            body = (r.text or "").lower()
            if not (("<input" in body and "password" in body)
                    or "name=\"password\"" in body
                    or "type=\"password\"" in body):
                continue
        if r.status_code in [200, 401, 403]:
            sev = "HIGH" if r.status_code == 200 else "MEDIUM"
            finding(sev, f"Admin panel found: {label} ({path})",
                    url, f"HTTP {r.status_code}", r.text[:200])

    # Try default credentials (skip spray in quick mode)
    if QUICK_MODE:
        return
    for endpoint, fmt in ADMIN_LOGIN_ENDPOINTS:
        login_url = urljoin(base_url, endpoint)
        for username, password in DEFAULT_CREDS[:8]:
            try:
                if fmt == "json":
                    r = session.post(login_url,
                                     json={"username": username, "password": password,
                                           "email": username},
                                     verify=False, timeout=5)
                else:
                    r = session.post(login_url,
                                     data={"username": username, "password": password,
                                           "user": username, "pass": password},
                                     verify=False, timeout=5)

                body = r.text.lower()
                if r.status_code in [200, 201]:
                    if any(x in body for x in
                           ["token", "session", "dashboard", "welcome", "success",
                            "access_token", "logged in"]):
                        finding("CRITICAL",
                                f"Default credentials work: {username}:{password}",
                                login_url, f"POST {endpoint} with {username}:{password}",
                                r.text[:300])
                        break
            except Exception:
                pass


# ─────────────────────────────────────────────────────────
# JavaScript Source Maps
# ─────────────────────────────────────────────────────────

JS_SECRET_PATTERNS = [
    ("private key", "CRITICAL",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Supabase service_role key", "CRITICAL",
     re.compile(r"service_role[^A-Za-z0-9]{0,20}(eyJ[A-Za-z0-9_-]{10,}\."
                r"[A-Za-z0-9_-]{10,})")),
    ("Stripe live secret key", "HIGH",
     re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("AWS access key", "HIGH",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", "HIGH",
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|"
                r"github_pat_[A-Za-z0-9_]{20,})\b")),
    ("Slack token", "HIGH",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
]


def _mask_secret(value: str) -> str:
    if len(value) <= 12:
        return value[:4] + "..."
    return value[:6] + "..." + value[-4:]


def test_js_secrets(base_url: str, session):
    """Scan JS bundles and source maps for unmistakable live secrets.

    Only prefix-anchored, high-confidence formats are reported; public
    Firebase/Supabase anon config and generic "apiKey" strings are ignored.
    Secrets are masked and never validated against third-party APIs.
    """
    print(f"\033[1;35m[*] JS secret scan: {base_url}\033[0m")
    r = probe(session, base_url)
    if not r:
        return

    refs = re.findall(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', r.text or "")
    refs += re.findall(r'"(/[^"]+\.js)"', r.text or "")
    seen, texts = set(), []
    for ref in refs[:20]:
        js_url = urljoin(base_url, ref.split("?")[0])
        if js_url in seen:
            continue
        seen.add(js_url)
        try:
            rr = session.get(js_url, timeout=10)
        except Exception:  # noqa: BLE001
            continue
        if rr.status_code != 200 or len(rr.content) > 3_000_000:
            continue
        texts.append((js_url, rr.text or ""))
        map_url = js_url + ".map"
        try:
            rm = session.get(map_url, timeout=10)
            if rm.status_code == 200 and len(rm.content) < 5_000_000:
                try:
                    data = rm.json()
                    for chunk in (data.get("sourcesContent") or [])[:50]:
                        if isinstance(chunk, str):
                            texts.append((map_url, chunk))
                except Exception:  # noqa: BLE001
                    pass
        except Exception:  # noqa: BLE001
            pass

    reported = set()
    for source_url, text in texts:
        for label, severity, pattern in JS_SECRET_PATTERNS:
            for m in pattern.finditer(text):
                secret = m.group(0)
                if label == "Supabase service_role key":
                    secret = m.group(1)
                key = (label, secret)
                if key in reported:
                    continue
                reported.add(key)
                finding(severity, f"Secret in JavaScript: {label}",
                        source_url,
                        _mask_secret(secret),
                        "High-confidence key format in client-side bundle; "
                        "not validated externally. Rotate/verify only with "
                        "authorization.")
                if len(reported) >= 20:
                    return


def test_source_maps(base_url: str, session):
    print(f"\033[1;35m[*] Source map exposure: {base_url}\033[0m")

    # Crawl page for JS files, then check .map
    r = probe(session, base_url)
    if not r:
        return

    control = soft_404_control(session, base_url)
    js_files = re.findall(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', r.text)
    js_files += re.findall(r'"(/[^"]+\.js)"', r.text)

    for js_path in (js_files[:4] if QUICK_MODE else js_files[:20]):
        # Clean query string
        clean = js_path.split("?")[0]
        map_url = urljoin(base_url, clean + ".map")
        r2 = probe(session, map_url)
        if r2 and r2.status_code == 200 and not is_soft_404(r2, control) \
                and not looks_like_html(r2):
            try:
                data = r2.json()
                if "sources" in data or "sourcesContent" in data:
                    source_count = len(data.get("sources", []))
                    finding("HIGH",
                            f"JavaScript source map exposed: {clean}.map",
                            map_url,
                            f"{source_count} source files recoverable",
                            str(data.get("sources", []))[:300])
            except Exception:
                if len(r2.text) > 100:
                    finding("MEDIUM", f"Possible source map: {clean}.map",
                            map_url, "", r2.text[:200])

    # Check common names
    for map_name in ["/static/js/main.chunk.js.map", "/static/js/app.js.map",
                     "/app.js.map", "/bundle.js.map", "/main.js.map",
                     "/dist/app.js.map", "/build/static/js/main.js.map"]:
        map_url = urljoin(base_url, map_name)
        r = probe(session, map_url)
        if r and r.status_code == 200 and not is_soft_404(r, control) \
                and not looks_like_html(r):
            try:
                data = r.json()
                if "sources" in data:
                    finding("HIGH", f"Source map exposed: {map_name}",
                            map_url, f"{len(data['sources'])} sources",
                            str(data["sources"][:5]))
            except Exception:
                pass


# ─────────────────────────────────────────────────────────
# OpenAPI / Swagger Endpoints
# ─────────────────────────────────────────────────────────

SWAGGER_PATHS = [
    "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
    "/api-docs", "/api-docs.json", "/api/api-docs",
    "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/openapi.json", "/openapi.yaml", "/openapi/v3/api-docs",
    "/swagger-ui.html", "/swagger-ui/", "/api/swagger",
    "/api/v1/swagger.json", "/api/v2/swagger.json",
    "/api/swagger.json", "/docs/swagger.json",
    "/redoc", "/redoc.standalone.html",
    "/_swagger", "/swagger/index.html",
    "/webjars/swagger-ui/index.html",
]

SENSITIVE_API_PATTERNS = [
    r'/admin', r'/internal', r'/debug', r'/private',
    r'password', r'secret', r'token', r'key', r'credential',
    r'/user.*delete', r'/admin.*create', r'deleteAll',
]


def test_swagger_exposure(base_url: str, session):
    print(f"\033[1;35m[*] Swagger/OpenAPI: {base_url}\033[0m")
    control = soft_404_control(session, base_url)

    for path in (SWAGGER_PATHS[:4] if QUICK_MODE else SWAGGER_PATHS):
        url = urljoin(base_url, path)
        r = probe(session, url)
        if not r or r.status_code != 200 or is_soft_404(r, control):
            continue

        body = r.text
        ct = r.headers.get("Content-Type", "")

        # Check for OpenAPI spec content
        if any(x in body for x in ["swagger", "openapi", "paths", "\"info\""]):
            finding("MEDIUM", f"API spec exposed: {path}",
                    url, "Full API endpoint listing accessible", body[:200])

            # Look for sensitive endpoints
            sensitive = []
            for pat in SENSITIVE_API_PATTERNS:
                if re.search(pat, body, re.IGNORECASE):
                    sensitive.append(pat)
            if sensitive:
                finding("HIGH",
                        f"API spec reveals sensitive endpoints: {path}",
                        url, f"Patterns: {sensitive[:5]}", body[:500])


# ─────────────────────────────────────────────────────────
# Prometheus Metrics
# ─────────────────────────────────────────────────────────

METRICS_PATHS = [
    "/metrics", "/api/metrics", "/_metrics",
    "/prometheus", "/api/prometheus",
    "/stats", "/api/stats",
    "/internal/metrics", "/debug/metrics",
]

METRICS_SENSITIVE = [
    r'db_connections', r'database_pool', r'redis_',
    r'secret', r'password', r'token', r'api_key',
    r'error.*rate', r'exception', r'5[0-9][0-9]_requests',
    r'request_duration', r'memory_usage', r'cpu_usage',
]


def test_metrics_exposure(base_url: str, session):
    print(f"\033[1;35m[*] Prometheus metrics: {base_url}\033[0m")
    control = soft_404_control(session, base_url)

    for path in (METRICS_PATHS[:3] if QUICK_MODE else METRICS_PATHS):
        url = urljoin(base_url, path)
        r = probe(session, url)
        if not r or r.status_code != 200 or is_soft_404(r, control):
            continue
        body = r.text

        # Prometheus text format
        if re.search(r'^# (HELP|TYPE) ', body, re.MULTILINE):
            finding("MEDIUM", f"Prometheus metrics exposed: {path}",
                    url, "Application internals visible", body[:300])
            # Check for sensitive metric names
            for pat in METRICS_SENSITIVE:
                if re.search(pat, body, re.IGNORECASE):
                    finding("HIGH",
                            f"Sensitive metric exposed: {pat}",
                            url, f"Pattern match: {pat}", body[:300])


# ─────────────────────────────────────────────────────────
# Heap Dumps / Debug Endpoints
# ─────────────────────────────────────────────────────────

HEAP_PATHS = [
    "/debug/pprof/heap", "/debug/pprof/goroutine",
    "/debug/pprof/", "/debug/pprof/trace",
    "/api/debug/heap", "/internal/debug",
    "/debug/vars", "/debug/gc",
    "/debug/threads", "/debug/requests",
    "/__debug__/", "/dev/null",
    "/api/v1/debug", "/v1/debug",
]


def test_heap_dumps(base_url: str, session):
    print(f"\033[1;35m[*] Heap/debug dumps: {base_url}\033[0m")
    control = soft_404_control(session, base_url)
    for path in (HEAP_PATHS[:2] if QUICK_MODE else HEAP_PATHS):
        url = urljoin(base_url, path)
        r = probe(session, url)
        if not r or r.status_code != 200 or is_soft_404(r, control):
            continue
        body_len = len(r.content)
        body = r.text

        if "pprof" in path and body_len > 1000 and \
                re.search(r"pprof|goroutine|heap profile", body, re.I):
            finding("HIGH", f"Go pprof debug endpoint: {path}",
                    url, f"Size: {body_len} bytes",
                    "Memory profile may contain sensitive runtime data")
        elif "vars" in path and "{" in body:
            finding("MEDIUM", f"Debug vars exposed: {path}",
                    url, "Runtime variable dump", body[:300])
        elif body_len > 10000:
            finding("HIGH", f"Large debug dump: {path}",
                    url, f"Size: {body_len} bytes", body[:200])


# ─────────────────────────────────────────────────────────
# Main runner
# ─────────────────────────────────────────────────────────

QUICK_MODE = False

class BudgetExceeded(requests.exceptions.Timeout):
    """Raised when the module's wall-clock budget is spent."""


class _BudgetSession(requests.Session):
    def __init__(self, deadline):
        super().__init__()
        self._deadline = deadline

    def request(self, *args, **kwargs):
        if time.monotonic() >= self._deadline:
            raise BudgetExceeded("credential_exposure budget exhausted")
        return super().request(*args, **kwargs)


def run(targets: List[str], auth_token: str = None, quick: bool = False,
        budget_seconds: float = None):
    global QUICK_MODE
    QUICK_MODE = quick
    budget = (budget_seconds if budget_seconds is not None
              else (45.0 if quick else 120.0))
    session = _BudgetSession(time.monotonic() + budget)
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    tests = (
        test_git_exposure, test_env_files, test_backup_files,
        test_admin_default_creds, test_js_secrets, test_source_maps,
        test_swagger_exposure,
        test_metrics_exposure, test_heap_dumps,
    )

    for base_url in targets:
        ok, reason = probe_reachable(session, base_url)
        if not ok:
            unreachable_report(__name__, base_url, reason)
            continue

        print(f"\n\033[1;35m[*] Credential Exposure → {base_url}\033[0m")
        for fn in tests:
            try:
                fn(base_url, session)
            except BudgetExceeded:
                print(f"   [!] {budget:.0f}s budget exhausted — partial results",
                      flush=True)
                return FINDINGS
            except Exception:
                pass

    return FINDINGS


if __name__ == "__main__":
    targets = sys.argv[1:] or ["http://localhost:8080"]
    results = run(targets)
    print(f"\n[+] {len(results)} findings")
