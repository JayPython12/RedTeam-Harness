#!/usr/bin/env python3
"""Behavioural tests for passive recon parsing (no network)."""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import modules.recon_api as R
import modules.recon as recon_mod


def fake_run_cmd(cmd, shell=False, capture=True, targets=None):
    if isinstance(cmd, str):
        url = cmd
    else:
        url = " ".join(str(part) for part in cmd)
    if "crt.sh" in url:
        return json.dumps([
            {"name_value": "example.com\nwww.example.com"},
            {"name_value": "*.api.example.com"},
            {"name_value": "evil.example.net"},
        ]), 0
    if "rdap.org" in url:
        return json.dumps({
            "handle": "EXAMPLE-1",
            "status": ["active"],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
            "events": [{"eventAction": "expiration",
                        "eventDate": "2027-01-01T00:00:00Z"}],
            "entities": [{"roles": ["registrar"],
                          "vcardArray": ["vcard", [["fn", {}, "text",
                                                   "Example Registrar"]]]}],
        }), 0
    if "api.shodan.io" in url:
        return json.dumps({"subdomains": ["www", "api"],
                           "data": [{"subdomain": "www"}]}), 0
    if isinstance(cmd, list) and cmd[:1] == ["dig"]:
        record = cmd[3] if len(cmd) > 3 else ""
        if record == "_dmarc.example.com":
            return 'v=DMARC1; p=none', 0
        return "192.0.2.10", 0
    return "", 1


def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")
    return condition


def main():
    original = recon_mod.run_cmd
    recon_mod.run_cmd = fake_run_cmd
    results = []
    try:
        names = R.certificate_transparency("example.com", 500)
        results.append(check("CT names are filtered and de-wildcarded",
                             "www.example.com" in names and
                             "api.example.com" in names and
                             all("evil" not in n for n in names)))

        info = R.rdap("example.com")
        results.append(check("RDAP parses registrar/nameservers/events",
                             info.get("registrar") == "Example Registrar" and
                             info.get("nameservers") == ["ns1.example.com"] and
                             info.get("events", {}).get("expiration")))

        dns = R.dns_records("example.com")
        results.append(check("DNS parses A and DMARC",
                             dns.get("A") == ["192.0.2.10"] and
                             dns.get("DMARC") == ["v=DMARC1; p=none"]))

        os.environ["SHODAN_API_KEY"] = "test-key-not-real"
        shodan = R.shodan_domain("example.com", 500)
        results.append(check("Shodan domain parses subdomains",
                             shodan.get("subdomains") == ["www", "api"]))
        del os.environ["SHODAN_API_KEY"]

        with tempfile.TemporaryDirectory() as tmp:
            R.FINDINGS.clear()
            R._SEEN.clear()
            findings = R.run(["https://example.com/"],
                             recon_api={"sources": ["crt", "rdap", "dns"],
                                        "output_dir": tmp})
            out = Path(tmp) / "recon_api_example.com.json"
            data = json.loads(out.read_text())
            subs = (Path(tmp) / "subdomains.txt").read_text().splitlines()
            results.append(check("run writes normalized JSON and subdomains",
                                 out.exists() and
                                 "www.example.com" in data["subdomains"] and
                                 "www.example.com" in subs))
            results.append(check("run records RDAP and DNS",
                                 data["rdap"].get("registrar") and
                                 data["dns"].get("A")))
            results.append(check("run emits an inventory finding",
                                 any(f["title"] == "Passive recon inventory"
                                     for f in findings)))
            results.append(check("API key is not written to output",
                                 "test-key-not-real" not in out.read_text()))
    finally:
        recon_mod.run_cmd = original

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
