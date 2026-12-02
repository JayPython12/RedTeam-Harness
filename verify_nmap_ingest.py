#!/usr/bin/env python3
import json, os, subprocess, sys, tempfile
sys.path.insert(0, ".")
import nmap_ingest as N

XML = """<?xml version="1.0"?><nmaprun>
<host><address addr="10.0.0.5" addrtype="ipv4"/><hostnames><hostname name="lab.test"/></hostnames>
<ports>
 <port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4"/></port>
 <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24.0"/></port>
 <port protocol="tcp" portid="443"><state state="open"/><service name="ssl/http" product="nginx" version="1.24.0"/></port>
 <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Samba" version="3.0.20"/>
  <script id="smb-vuln-ms17-010" output="VULNERABLE"/></port>
</ports></host></nmaprun>"""

def main():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "scan.xml"); open(p, "w").write(XML)
        assets = N.parse(p)
        findings = N.match_cves(assets)
        titles = [f["title"] for f in findings]
        ok1 = (len(assets) == 1 and len(assets[0]["ports"]) == 4
               and any("vsftpd" in t for t in titles)
               and any("EternalBlue" in t for t in titles)
               and not any("nginx" in t for t in titles))
        print(f"[{'PASS' if ok1 else 'FAIL'}] nmap XML assets/CVEs: {titles}")

        rp = os.path.join(d, "rust.txt")
        open(rp, "w").write("Open 10.0.0.6:22\nOpen 10.0.0.6:8080\n")
        rassets = N.parse(rp)
        ok2 = len(rassets) == 1 and len(rassets[0]["ports"]) == 2
        print(f"[{'PASS' if ok2 else 'FAIL'}] rustscan text parse: {rassets}")

        out = os.path.join(d, "findings.json"); ep = os.path.join(d, "ep.txt")
        sys.argv = ["nmap_ingest.py", p, "-o", out, "--assets", os.path.join(d, "a.json"),
                    "--endpoints", ep]
        rc = N.main()
        eps = open(ep).read().split()
        ok3 = rc == 0 and os.path.exists(out) and len(eps) >= 2
        print(f"[{'PASS' if ok3 else 'FAIL'}] CLI outputs: endpoints={eps}")
    print("\nRESULT:", "ALL PASS" if ok1 and ok2 and ok3 else "FAILURES")
    return 0 if ok1 and ok2 and ok3 else 1

if __name__ == "__main__":
    sys.exit(main())
