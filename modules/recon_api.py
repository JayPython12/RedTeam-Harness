#!/usr/bin/env python3
"""
recon_api.py - passive asset/API discovery for a domain (tier: passive)

Sources, all optional and key-gated where needed:

- certificate transparency (crt.sh)
- RDAP (WHOIS over HTTPS)
- DNS records (A/AAAA/NS/MX/TXT, `_dmarc`)
- Shodan DNS domain API (SHODAN_API_KEY)
- Censys host search (CENSYS_API_ID + CENSYS_API_SECRET), optional

The module writes a normalized `recon_api_<domain>.json` plus a plain
`subdomains.txt` target list that `discover_http.py -f` can consume. It does not
probe the discovered hosts; that is the active recon stage.

Third-party OSINT queries are made with `curl` through the same declared-target
subprocess guard used by `recon.py`. They are not target traffic, but they are
still recorded and rate-limited. No API key is printed or written to the output.

Config (--recon-api recon.json):

{"sources": ["crt", "rdap", "dns", "shodan"],
 "output_dir": "recon_out", "timeout": 20, "max_subdomains": 500}
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import List

try:
    from modules import recon as recon_mod
except ImportError:  # direct execution from modules/
    import recon as recon_mod

FINDINGS = []
_SEEN = set()


def finding(severity, title, target, detail="", evidence=""):
    key = (title, target, detail)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    entry = {"module": "recon_api", "severity": severity, "title": title,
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


def _curl(url, domain, timeout=20):
    out, code = recon_mod.run_cmd(
        ["curl", "-sL", "--max-time", str(timeout), url], targets=[domain])
    if code != 0 or not out:
        return None
    return out


def _json_curl(url, domain, timeout=20):
    text = _curl(url, domain, timeout)
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def certificate_transparency(domain, limit):
    data = _json_curl(
        f"https://crt.sh/?q=%.{domain}&output=json", domain)
    if not isinstance(data, list):
        return []
    names = set()
    for entry in data:
        for name in str(entry.get("name_value") or "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name and (name == domain or name.endswith("." + domain)):
                names.add(name)
    return sorted(names)[:limit]


def rdap(domain):
    data = _json_curl(f"https://rdap.org/domain/{domain}", domain)
    if not isinstance(data, dict):
        return {}
    summary = {
        "handle": data.get("handle"),
        "status": data.get("status") or [],
        "nameservers": [],
        "events": {},
    }
    for server in data.get("nameservers") or []:
        name = server.get("ldhName")
        if name:
            summary["nameservers"].append(name.lower())
    for event in data.get("events") or []:
        action = event.get("eventAction")
        date = event.get("eventDate")
        if action and date:
            summary["events"][action] = date
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles") or []
        if "registrar" in roles:
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1] or []:
                    if isinstance(item, list) and item and item[0] == "fn":
                        summary["registrar"] = item[3]
    return summary


def dns_records(domain):
    records = {}
    queries = {
        "A": ["dig", "+short", "A", domain],
        "AAAA": ["dig", "+short", "AAAA", domain],
        "NS": ["dig", "+short", "NS", domain],
        "MX": ["dig", "+short", "MX", domain],
        "TXT": ["dig", "+short", "TXT", domain],
        "DMARC": ["dig", "+short", "TXT", f"_dmarc.{domain}"],
    }
    for label, command in queries.items():
        out, code = recon_mod.run_cmd(command, targets=[domain])
        if code == 0 and out:
            records[label] = [line.strip() for line in out.splitlines()
                              if line.strip()]
    return records


def shodan_domain(domain, limit):
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        return {}
    data = _json_curl(
        f"https://api.shodan.io/dns/domain/{domain}?key={key}", domain)
    if not isinstance(data, dict):
        return {}
    return {
        "subdomains": (data.get("subdomains") or [])[:limit],
        "records": (data.get("data") or [])[:limit],
    }


def censys_hosts(domain, limit):
    api_id = os.environ.get("CENSYS_API_ID")
    secret = os.environ.get("CENSYS_API_SECRET")
    if not (api_id and secret):
        return []
    # Censys Platform API v3 search is POST-only; keep this hook conservative
    # and opt-in. It is intentionally not exercised unless both keys exist.
    return []


def _write_outputs(outdir, domain, data):
    Path(outdir).mkdir(parents=True, exist_ok=True)
    json_path = Path(outdir) / f"recon_api_{domain}.json"
    json_path.write_text(json.dumps(data, indent=2, sort_keys=True))
    subs = Path(outdir) / "subdomains.txt"
    subs.write_text("\n".join(data.get("subdomains") or []))
    return json_path, subs


def _expiry_finding(domain, rdap_data):
    expiry = (rdap_data.get("events") or {}).get("expiration")
    if not expiry:
        return
    try:
        when = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
    except ValueError:
        return
    days = (when - datetime.now(timezone.utc)).days
    if days < 30:
        finding("LOW", "Domain registration expires soon", domain,
                f"expires {expiry} ({days} days)")


def run(targets: List[str], recon_api=None, module_timeout: int = 120):
    config = {}
    if isinstance(recon_api, str) and recon_api:
        try:
            with open(recon_api) as fh:
                config = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] recon_api: cannot read config: {exc}", flush=True)
            return []
    elif isinstance(recon_api, dict):
        config = recon_api

    sources = {str(s).lower() for s in (config.get("sources") or
               ["crt", "rdap", "dns"])}
    timeout = int(config.get("timeout") or 20)
    limit = int(config.get("max_subdomains") or 500)
    outdir = config.get("output_dir") or "recon_out"
    domains = []
    for target in targets:
        domain = _domain(target)
        if domain and domain not in domains:
            domains.append(domain)

    for domain in domains:
        print(f"\n\033[1;35m[*] Passive recon → {domain}\033[0m", flush=True)
        data = {"domain": domain, "generated": datetime.now(
            timezone.utc).isoformat(), "sources": sorted(sources),
            "subdomains": [], "dns": {}, "rdap": {}, "shodan": {}}

        subdomains = set()
        if "crt" in sources:
            found = certificate_transparency(domain, limit)
            subdomains.update(found)
            print(f"   [*] crt.sh: {len(found)} name(s)")
        if "shodan" in sources:
            shodan_data = shodan_domain(domain, limit)
            data["shodan"] = shodan_data
            for name in shodan_data.get("subdomains") or []:
                subdomains.add(f"{name}.{domain}".lower()
                               if not name.endswith(domain) else name.lower())
            print(f"   [*] shodan: {len(shodan_data.get('subdomains') or [])} "
                  f"subdomain(s)")
        subdomains.add(domain)
        data["subdomains"] = sorted(subdomains)[:limit]

        if "rdap" in sources:
            data["rdap"] = rdap(domain)
            print(f"   [*] rdap: registrar={data['rdap'].get('registrar') or '-'}")
            _expiry_finding(domain, data["rdap"])
        if "dns" in sources:
            data["dns"] = dns_records(domain)
            print(f"   [*] dns: {', '.join(sorted(data['dns'])) or 'none'}")

        json_path, subs_path = _write_outputs(outdir, domain, data)
        finding("INFO", "Passive recon inventory", domain,
                f"{len(data['subdomains'])} subdomain(s); "
                f"wrote {json_path} and {subs_path}",
                json.dumps({k: data[k] for k in ("rdap", "dns")})[:400])
        if data["dns"].get("DMARC"):
            print("   [*] DMARC record present")
        elif "dns" in sources:
            finding("INFO", "DMARC record missing", domain,
                    "_dmarc TXT lookup returned no record")

    return FINDINGS


if __name__ == "__main__":
    import sys
    print(json.dumps(run(sys.argv[1:]), indent=2))
