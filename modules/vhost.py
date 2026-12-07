#!/usr/bin/env python3
"""
vhost.py - active virtual-host discovery (read-only)

Sends one GET per candidate `Host` header to a target endpoint and compares the
response signature (status, content type, length, body hash, title) with the
baseline host. Different responses are reported as inventory candidates, not as
vulnerabilities.

Config (--vhost vhost.json):

{"url": "https://203.0.113.10/", "hostnames": ["admin.example.com"],
 "domain": "example.com", "wordlist": "wordlists/subdomains.txt",
 "timeout": 5, "output_dir": "recon_out"}

Scope note: candidate hostnames must pass the engagement scope check. If the
scope only covers the IP, supply explicit in-scope hostnames (for example the
domain's wildcard entry).
"""
import hashlib
import json
import re
from pathlib import Path
from typing import List
from urllib.parse import urlparse

import requests

try:
    import scope as scope_mod
except Exception:  # pragma: no cover
    scope_mod = None

FINDINGS = []
_SEEN = set()

DEFAULT_LABELS = [
    "www", "api", "app", "admin", "portal", "dashboard", "auth", "login",
    "sso", "dev", "staging", "stage", "test", "qa", "uat", "demo", "beta",
    "internal", "intranet", "vpn", "mail", "git", "jenkins", "grafana",
    "kibana", "status", "support", "docs", "wiki", "blog", "shop", "cdn",
    "static", "assets", "media", "m", "mobile", "ws",
]
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def finding(severity, title, target, detail="", evidence=""):
    key = (title, target, detail)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    entry = {"module": "vhost", "severity": severity, "title": title,
             "url": target, "detail": detail,
             "evidence": str(evidence)[:400], "confidence": "candidate"}
    FINDINGS.append(entry)
    color = {"HIGH": "\033[0;31m", "MEDIUM": "\033[0;33m",
             "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title} :: {detail}", flush=True)
    return entry


def _labels(config):
    path = config.get("wordlist")
    if path and Path(path).is_file():
        labels = [line.strip() for line in Path(path).read_text().splitlines()
                  if line.strip() and not line.startswith("#")]
    else:
        labels = list(DEFAULT_LABELS)
    labels.extend(config.get("extra_labels") or [])
    seen, out = set(), []
    for label in labels:
        label = label.strip().lower().rstrip(".")
        if label and label not in seen:
            seen.add(label)
            out.append(label)
    return out


def _signature(response):
    body = response.content or b""
    title = ""
    match = TITLE_RE.search(response.text or "")
    if match:
        title = " ".join(match.group(1).split())[:120]
    return (response.status_code,
            (response.headers.get("Content-Type") or "").split(";")[0],
            len(body), hashlib.sha256(body).hexdigest()[:16], title)


def _permitted(host):
    if scope_mod is None:
        return True
    return scope_mod.permits_host(host)


def run(targets: List[str], vhost=None, module_timeout: int = 120):
    config = {}
    if isinstance(vhost, str) and vhost:
        try:
            with open(vhost) as fh:
                config = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] vhost: cannot read config: {exc}", flush=True)
            return []
    elif isinstance(vhost, dict):
        config = vhost

    url = config.get("url") or (targets[0] if targets else None)
    if not url:
        print("[SKIP] vhost: no --vhost url or target", flush=True)
        return []
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not host:
        print("[SKIP] vhost: cannot determine target host", flush=True)
        return []

    hostnames = list(config.get("hostnames") or [])
    domain = config.get("domain")
    if domain:
        labels = _labels(config)
        hostnames.extend(f"{label}.{domain}" for label in labels)
    hostnames = list(dict.fromkeys(h.strip().lower() for h in hostnames if h))
    if not hostnames:
        print("[SKIP] vhost: no candidate hostnames", flush=True)
        return []

    timeout = float(config.get("timeout") or 5)
    outdir = config.get("output_dir") or "recon_out"
    Path(outdir).mkdir(parents=True, exist_ok=True)
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)",
                            "Accept": "*/*"})
    baseline_host = host

    def get(hostname):
        return session.get(url, headers={"Host": hostname}, timeout=timeout,
                           verify=False, allow_redirects=False)

    try:
        baseline = get(baseline_host)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] vhost: baseline failed: {exc}", flush=True)
        return []
    baseline_sig = _signature(baseline)
    print(f"\n\033[1;35m[*] Virtual hosts → {host} "
          f"(baseline {baseline.status_code})\033[0m", flush=True)

    results = {}
    for hostname in hostnames:
        if not _permitted(hostname):
            print(f"   [-] skip out-of-scope vhost: {hostname}", flush=True)
            continue
        try:
            response = get(hostname)
        except Exception:
            continue
        signature = _signature(response)
        if signature == baseline_sig:
            continue
        results[hostname] = {
            "status": response.status_code,
            "content_type": signature[1],
            "length": signature[2],
            "title": signature[4],
            "hash": signature[3],
        }
        finding("INFO", "Virtual host responds differently", hostname,
                f"Host={hostname} status={response.status_code} "
                f"len={len(response.content or b'')} title={signature[4] or '-'}",
                json.dumps(results[hostname])[:400])

    path = Path(outdir) / f"vhost_{host}.json"
    path.write_text(json.dumps({"url": url, "baseline": baseline_sig,
                                "candidates": results},
                               indent=2, sort_keys=True))
    finding("INFO", "Virtual host inventory", host,
            f"{len(results)} candidate(s); wrote {path}",
            json.dumps(results)[:400])
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(json.dumps(run(sys.argv[1:]), indent=2))
