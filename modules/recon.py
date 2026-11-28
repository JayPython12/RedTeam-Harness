#!/usr/bin/env python3
"""
recon.py - Passive + Active Recon Module
Subdomain enum, live host probing, port scanning, tech fingerprinting
"""

import subprocess
import os
import json
import sys
from pathlib import Path
from datetime import datetime


def banner(msg):
    print(f"\n\033[1;36m[RECON]\033[0m {msg}")


def run_cmd(cmd, shell=False, capture=True):
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=capture,
            text=True, timeout=300
        )
        return result.stdout.strip(), result.returncode
    except subprocess.TimeoutExpired:
        return "", 1
    except FileNotFoundError:
        return f"[!] Tool not found: {cmd[0] if isinstance(cmd, list) else cmd}", 1


def check_tools():
    tools = ["subfinder", "amass", "httpx", "nmap", "whatweb", "wafw00f", "curl"]
    missing = []
    for t in tools:
        out, code = run_cmd(["which", t])
        if code != 0:
            missing.append(t)
    if missing:
        print(f"\033[1;33m[WARN]\033[0m Missing tools (install with apt/go): {', '.join(missing)}")
    return missing


def subdomain_enum(domain, outdir):
    banner(f"Subdomain enumeration: {domain}")
    subs_file = outdir / "subdomains_raw.txt"
    combined = set()

    # subfinder
    out, _ = run_cmd(["subfinder", "-d", domain, "-silent", "-all"])
    if out:
        combined.update(out.splitlines())
        banner(f"subfinder: {len(out.splitlines())} results")

    # amass passive
    out, _ = run_cmd(["amass", "enum", "-passive", "-d", domain, "-silent"])
    if out:
        combined.update(out.splitlines())
        banner(f"amass: {len(out.splitlines())} results")

    # crt.sh via curl
    crt_cmd = f'curl -s "https://crt.sh/?q=%.{domain}&output=json" | python3 -c "import sys,json;[print(e[\'name_value\']) for e in json.load(sys.stdin) if \'*\' not in e[\'name_value\']]" 2>/dev/null'
    out, _ = run_cmd(crt_cmd, shell=True)
    if out:
        combined.update(out.splitlines())
        banner(f"crt.sh: {len(out.splitlines())} results")

    combined = sorted({s.strip().lower() for s in combined if s.strip()})
    subs_file.write_text("\n".join(combined))
    banner(f"Total unique subdomains: {len(combined)} → {subs_file}")
    return combined, subs_file


def probe_live_hosts(subs_file, outdir):
    banner("Probing live hosts with httpx")
    live_file = outdir / "live_hosts.txt"
    titles_file = outdir / "live_hosts_detail.json"

    out, code = run_cmd([
        "httpx", "-l", str(subs_file),
        "-silent", "-json",
        "-title", "-status-code", "-tech-detect",
        "-follow-redirects", "-threads", "50",
        "-timeout", "10"
    ])

    live = []
    if out:
        for line in out.splitlines():
            try:
                entry = json.loads(line)
                live.append(entry)
            except json.JSONDecodeError:
                pass

    urls = [h.get("url", "") for h in live]
    live_file.write_text("\n".join(urls))
    titles_file.write_text(json.dumps(live, indent=2))
    banner(f"Live hosts: {len(live)} → {live_file}")
    return live, live_file


def port_scan(live_file, outdir):
    banner("Port scanning with nmap")
    nmap_out = outdir / "nmap_results"

    out, code = run_cmd([
        "nmap", "-iL", str(live_file),
        "-sV", "-sC", "-T4",
        "--open",
        "-p", "21,22,23,25,80,443,3000,3306,4000,5000,5432,6379,8000,8080,8443,8888,9000,9200,27017",
        "-oA", str(nmap_out)
    ])

    banner(f"Nmap results → {nmap_out}.nmap")
    return nmap_out


def waf_detect(live_file, outdir):
    banner("WAF detection with wafw00f")
    waf_file = outdir / "waf_results.txt"
    results = []

    with open(live_file) as f:
        hosts = [l.strip() for l in f if l.strip()]

    for host in hosts[:50]:  # limit to first 50
        out, _ = run_cmd(["wafw00f", host, "-a"])
        if out:
            results.append(f"[{host}]\n{out}\n")

    waf_file.write_text("\n".join(results))
    banner(f"WAF results → {waf_file}")


def tech_fingerprint(live_file, outdir):
    banner("Tech fingerprinting with whatweb")
    tech_file = outdir / "tech_fingerprint.txt"

    out, _ = run_cmd([
        "whatweb", f"--input-file={live_file}",
        "--color=never", "-a", "3"
    ])
    tech_file.write_text(out)
    banner(f"Tech fingerprint → {tech_file}")


def js_endpoint_harvest(live_hosts, outdir):
    """Extract JS files and hidden endpoints from live hosts."""
    banner("Harvesting JS endpoints")
    js_file = outdir / "js_endpoints.txt"
    endpoints = set()

    for host in live_hosts[:20]:
        url = host.get("url", "")
        if not url:
            continue
        # Use gau/waybackurls if available
        out, code = run_cmd(["gau", "--subs", url])
        if code == 0 and out:
            for line in out.splitlines():
                if ".js" in line or "/api/" in line:
                    endpoints.add(line.strip())

        # Fallback: waybackurls
        out, code = run_cmd(["waybackurls", url])
        if code == 0 and out:
            for line in out.splitlines():
                if ".js" in line or "/api/" in line:
                    endpoints.add(line.strip())

    js_file.write_text("\n".join(sorted(endpoints)))
    banner(f"JS/API endpoints → {js_file} ({len(endpoints)} found)")
    return js_file


def run(domain, outdir: Path):
    # Intentionally no probe_reachable pre-check: recon exists to discover
    # whether anything is live. A dead apex must not abort subdomain
    # enumeration, which may still surface live hosts.
    outdir.mkdir(parents=True, exist_ok=True)
    check_tools()

    report = {
        "domain": domain,
        "timestamp": datetime.utcnow().isoformat(),
        "subdomains": [],
        "live_hosts": [],
    }

    subs, subs_file = subdomain_enum(domain, outdir)
    report["subdomains"] = list(subs)

    if subs_file.exists() and subs_file.stat().st_size > 0:
        live, live_file = probe_live_hosts(subs_file, outdir)
        report["live_hosts"] = live

        if live_file.exists() and live_file.stat().st_size > 0:
            port_scan(live_file, outdir)
            waf_detect(live_file, outdir)
            tech_fingerprint(live_file, outdir)

        js_endpoint_harvest(live, outdir)

    report_file = outdir / "recon_report.json"
    report_file.write_text(json.dumps(report, indent=2))
    banner(f"Recon complete → {report_file}")
    return report


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 recon.py <domain> [outdir]")
        sys.exit(1)
    domain = sys.argv[1]
    outdir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(f"./output/{domain}/recon")
    run(domain, outdir)
