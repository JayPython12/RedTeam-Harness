#!/usr/bin/env python3
"""nmap_ingest.py - turn nmap/rustscan output into assets, endpoints and findings.

  python3 nmap_ingest.py scan.xml -o findings.json \
      --assets assets.json --endpoints endpoints.txt

Version matches are candidate CVE hypotheses, not confirmed exploits. The
report must still include a working PoC.

Supports:
  * nmap XML (-oX)
  * nmap normal/grepable text
  * rustscan text
"""
import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET

import findings as findings_mod
import knowledge

CVE_SIGNATURES = [
    {"product": r"vsftpd", "version": r"2\.3\.4",
     "cve": "CVE-2011-2523", "severity": "CRITICAL",
     "title": "vsftpd 2.3.4 backdoor"},
    {"product": r"samba", "version": r"3\.0\.(?:20|21|22|23|24|25)",
     "cve": "CVE-2007-2447", "severity": "CRITICAL",
     "title": "Samba usermap_script command injection"},
    {"product": r"apache httpd", "version": r"2\.4\.49",
     "cve": "CVE-2021-41773", "severity": "CRITICAL",
     "title": "Apache 2.4.49 path traversal/RCE"},
    {"product": r"apache httpd", "version": r"2\.4\.50",
     "cve": "CVE-2021-42013", "severity": "CRITICAL",
     "title": "Apache 2.4.50 path traversal/RCE"},
    {"product": r"jenkins", "version": r"2\.441|2\.426\.2",
     "cve": "CVE-2024-23897", "severity": "HIGH",
     "title": "Jenkins CLI arbitrary file read"},
    {"product": r"exim", "version": r"4\.(?:87|88|89|90|91)",
     "cve": "CVE-2019-10149", "severity": "CRITICAL",
     "title": "Exim RCE (The Return of the WIZard)"},
    {"product": r"proftpd", "version": r"1\.3\.5",
     "cve": "CVE-2015-3306", "severity": "HIGH",
     "title": "ProFTPD mod_copy unauthenticated file copy"},
]


def _finding(sev, title, url, detail, evidence="", fingerprint=None):
    f = {"module": "nmap", "severity": sev, "title": title, "url": url,
         "detail": detail, "evidence": (evidence or "")[:500],
         "confidence": "candidate", "source": "nmap"}
    if fingerprint:
        f["fingerprint"] = fingerprint
    return f


def _http_url(host, port, service):
    svc = (service or "").lower()
    if not (svc.startswith("http") or svc in ("ssl/http", "https")
            or port in (80, 443, 8000, 8080, 8443, 8888)):
        return None
    scheme = "https" if ("ssl" in svc or port in (443, 8443)) else "http"
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def parse_nmap_xml(path):
    root = ET.parse(path).getroot()
    assets = []
    for host in root.findall("host"):
        addr = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr") or ""
                break
        hostnames = [h.get("name") for h in host.findall("./hostnames/hostname")
                     if h.get("name")]
        ports = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            scripts = {}
            for script in port.findall("script"):
                scripts[script.get("id", "")] = script.get("output", "")
            ports.append({
                "port": int(port.get("portid") or 0),
                "protocol": port.get("protocol") or "tcp",
                "service": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
                "extrainfo": service.get("extrainfo", "") if service is not None else "",
                "scripts": scripts,
            })
        if addr or ports:
            assets.append({"host": addr or (hostnames[0] if hostnames else ""),
                           "hostnames": hostnames, "ports": ports})
    return assets


def parse_text(path):
    assets = {}
    with open(path, errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            m = re.search(r"(\d{1,5})/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?", line)
            if m:
                port, proto, svc, rest = m.groups()
                host = ""
                hm = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                if hm:
                    host = hm.group(1)
                if not host:
                    continue
                a = assets.setdefault(host, {"host": host, "hostnames": [], "ports": []})
                a["ports"].append({"port": int(port), "protocol": proto,
                                   "service": svc, "product": rest or "",
                                   "version": "", "extrainfo": "", "scripts": {}})
            m = re.search(r"(?:Open|open)\s+(\S+):(\d+)", line)
            if m:
                host, port = m.group(1), int(m.group(2))
                a = assets.setdefault(host, {"host": host, "hostnames": [], "ports": []})
                if not any(p["port"] == port for p in a["ports"]):
                    a["ports"].append({"port": port, "protocol": "tcp",
                                       "service": "", "product": "",
                                       "version": "", "extrainfo": "", "scripts": {}})
    return list(assets.values())


def parse(path, source="auto"):
    if source == "auto":
        try:
            with open(path, errors="ignore") as fh:
                head = fh.read(200)
            source = "nmap" if "<nmaprun" in head or head.lstrip().startswith("<?xml") else "text"
        except Exception:  # noqa: BLE001
            source = "text"
    return parse_nmap_xml(path) if source == "nmap" else parse_text(path)


def match_cves(assets):
    findings = []
    for asset in assets:
        for port in asset["ports"]:
            blob = " ".join([port.get("service", ""), port.get("product", ""),
                             port.get("version", ""), port.get("extrainfo", "")])
            low = blob.lower()
            url = f"{asset['host']}:{port['port']}"
            for sig in CVE_SIGNATURES:
                if re.search(sig["product"], low, re.I) and \
                        re.search(sig["version"], port.get("version", ""), re.I):
                    fp = hashlib.sha256(
                        f"nmap|{asset['host']}|{port['port']}|{sig['cve']}".encode()
                    ).hexdigest()[:16]
                    findings.append(_finding(
                        sig["severity"], f"Known vulnerable component: {sig['title']}",
                        url, f"{sig['cve']} matched {blob.strip()}",
                        f"CVE: {sig['cve']}; service: {blob.strip()}",
                        fingerprint=fp))
            scripts = " ".join((port.get("scripts") or {}).values()).lower()
            if "smb-vuln-ms17-010" in " ".join((port.get("scripts") or {}).keys()).lower() \
                    or "vulnerable" in scripts and "ms17-010" in scripts:
                fp = hashlib.sha256(
                    f"nmap|{asset['host']}|{port['port']}|CVE-2017-0144".encode()
                ).hexdigest()[:16]
                findings.append(_finding(
                    "CRITICAL", "Known vulnerable component: SMBv1 EternalBlue",
                    url, "CVE-2017-0144 indicated by nmap smb-vuln-ms17-010",
                    "CVE-2017-0144; nmap script reported vulnerable",
                    fingerprint=fp))
    return findings


def main():
    ap = argparse.ArgumentParser(description="Ingest nmap/rustscan output")
    ap.add_argument("input")
    ap.add_argument("-o", "--output", required=True, help="findings JSON")
    ap.add_argument("--assets", help="write asset inventory JSON")
    ap.add_argument("--endpoints", help="write HTTP endpoints file")
    ap.add_argument("--source", choices=["auto", "nmap", "text"], default="auto")
    args = ap.parse_args()

    assets = parse(args.input, args.source)
    findings = findings_mod.finalize(
        knowledge.annotate_all(match_cves(assets)))
    endpoints = []
    for asset in assets:
        for port in asset["ports"]:
            url = _http_url(asset["host"], port["port"], port["service"])
            if url and url not in endpoints:
                endpoints.append(url)

    with open(args.output, "w") as fh:
        json.dump(findings, fh, indent=2)
    if args.assets:
        with open(args.assets, "w") as fh:
            json.dump(assets, fh, indent=2)
    if args.endpoints:
        with open(args.endpoints, "w") as fh:
            fh.write("\n".join(endpoints) + ("\n" if endpoints else ""))
    print(f"[ok] {len(assets)} hosts, {len(endpoints)} HTTP endpoints, "
          f"{len(findings)} candidate findings -> {args.output}")
    for f in findings[:10]:
        print(f"  [{f['severity']}] {f['title']} :: {f['url']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
