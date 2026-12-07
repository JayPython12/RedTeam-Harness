#!/usr/bin/env python3
"""
subdomains.py - active DNS subdomain discovery (read-only)

Pure-Python DNS brute-force plus wildcard detection. It resolves candidate
labels with `socket.getaddrinfo`, so the normal scope guard and rate limiter
apply to every lookup. No external binary is required.

Scope note: the scope must permit the subdomains you want to discover, e.g.
`*.example.com`, not just `example.com`. Out-of-scope candidates are skipped.

Config (--subdomains subdomains.json):

{"domains": ["example.com"], "wordlist": "wordlists/subdomains.txt",
 "threads": 10, "timeout": 3, "output_dir": "recon_out"}

Without a wordlist, a small built-in label list is used.
"""
import json
import random
import socket
import string
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import List

try:
    import scope as scope_mod
except Exception:  # pragma: no cover
    scope_mod = None

FINDINGS = []
_SEEN = set()

DEFAULT_WORDS = [
    "www", "api", "app", "admin", "portal", "dashboard", "auth", "login",
    "sso", "id", "dev", "staging", "stage", "test", "qa", "uat", "demo",
    "beta", "sandbox", "internal", "intranet", "vpn", "mail", "smtp", "imap",
    "git", "gitlab", "github", "jenkins", "ci", "cd", "build", "grafana",
    "prometheus", "kibana", "elastic", "redis", "db", "database", "mysql",
    "postgres", "mongo", "status", "support", "help", "docs", "wiki", "blog",
    "shop", "store", "pay", "billing", "cdn", "static", "assets", "media",
    "files", "upload", "download", "m", "mobile", "ws", "socket", "grpc",
]

INTERESTING = {
    "admin", "internal", "intranet", "vpn", "git", "gitlab", "jenkins",
    "ci", "grafana", "kibana", "redis", "db", "database", "mysql",
    "postgres", "mongo", "staging", "stage", "dev", "test", "qa", "uat",
    "sso", "auth", "login", "billing", "pay",
}


def finding(severity, title, target, detail="", evidence=""):
    key = (title, target, detail)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    entry = {"module": "subdomains", "severity": severity, "title": title,
             "url": target, "detail": detail,
             "evidence": str(evidence)[:400], "confidence": "candidate"}
    FINDINGS.append(entry)
    color = {"HIGH": "\033[0;31m", "MEDIUM": "\033[0;33m",
             "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title} :: {detail}", flush=True)
    return entry


def _domain(target):
    text = str(target or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.split("/", 1)[0].split(":", 1)[0].strip().lower()


def _resolve(host):
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC,
                                   socket.SOCK_STREAM)
    except Exception:
        return []
    ips = []
    for info in infos:
        address = info[4][0]
        if address not in ips:
            ips.append(address)
    return ips


def _words(config):
    path = config.get("wordlist")
    if path and Path(path).is_file():
        labels = [line.strip() for line in Path(path).read_text().splitlines()
                  if line.strip() and not line.startswith("#")]
    else:
        labels = list(DEFAULT_WORDS)
    labels.extend(config.get("extra_labels") or [])
    seen, out = set(), []
    for label in labels:
        label = label.strip().lower().rstrip(".")
        if label and label not in seen:
            seen.add(label)
            out.append(label)
    return out


def _write(outdir, domain, data):
    Path(outdir).mkdir(parents=True, exist_ok=True)
    path = Path(outdir) / f"subdomains_active_{domain}.json"
    path.write_text(json.dumps(data, indent=2, sort_keys=True))
    return path


def run(targets: List[str], subdomains_config=None, module_timeout: int = 120):
    config = {}
    if isinstance(subdomains_config, str) and subdomains_config:
        try:
            with open(subdomains_config) as fh:
                config = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] subdomains: cannot read config: {exc}", flush=True)
            return []
    elif isinstance(subdomains_config, dict):
        config = subdomains_config

    domains = []
    for value in (config.get("domains") or []) + list(targets):
        domain = _domain(value)
        if domain and domain not in domains:
            domains.append(domain)
    if not domains:
        print("[SKIP] subdomains: no domain target", flush=True)
        return []

    words = _words(config)
    threads = max(1, min(int(config.get("threads") or 10), 32))
    timeout = float(config.get("timeout") or 3)
    outdir = config.get("output_dir") or "recon_out"
    deadline = time.time() + max(20.0, float(module_timeout) * 0.8)

    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        for domain in domains:
            print(f"\n\033[1;35m[*] Active subdomains → {domain}\033[0m",
                  flush=True)
            wildcard_label = "".join(random.choices(string.ascii_lowercase,
                                                    k=16))
            wildcard_ips = _resolve(f"{wildcard_label}.{domain}")
            if wildcard_ips:
                finding("INFO", "DNS wildcard detected", domain,
                        f"*.{domain} -> {', '.join(wildcard_ips)}",
                        "Wildcard answers are excluded from results.")

            results = {}
            candidates = [f"{word}.{domain}" for word in words] + [domain]

            def probe(name):
                if time.time() > deadline:
                    return name, []
                ips = _resolve(name)
                if ips and wildcard_ips and set(ips).issubset(wildcard_ips):
                    ips = []
                return name, ips

            with ThreadPoolExecutor(max_workers=threads) as pool:
                for name, ips in pool.map(probe, candidates):
                    if ips:
                        results[name] = ips

            apex_ips = results.get(domain, [])
            print(f"   [*] resolved {len(results)} name(s) "
                  f"({'apex ' + ', '.join(apex_ips) if apex_ips else 'apex none'})")
            path = _write(outdir, domain, {
                "domain": domain, "wildcard_ips": wildcard_ips,
                "resolved": results,
            })
            finding("INFO", "Active subdomain inventory", domain,
                    f"{len(results)} name(s); wrote {path}",
                    json.dumps(results)[:400])
            for name in sorted(results):
                if name == domain:
                    continue
                label = name.split(".", 1)[0]
                if label in INTERESTING:
                    finding("INFO", "Interesting subdomain resolves", name,
                            f"ips={', '.join(results[name])}",
                            f"label={label} under {domain}")
    finally:
        socket.setdefaulttimeout(old_timeout)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(json.dumps(run(sys.argv[1:]), indent=2))
