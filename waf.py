#!/usr/bin/env python3
"""waf.py - lightweight WAF/block detection.

Not an evasion engine by itself. Used to decide whether a response is a block
page/filter rejection rather than an application response.
"""
import re

VENDOR_HEADERS = {
    "cloudflare": ("cf-ray", "cf-cache-status", "__cf_bm"),
    "akamai": ("akamai-", "x-akamai"),
    "sucuri": ("x-sucuri", "sucuri"),
    "aws": ("x-amzn-waf", "awselb"),
    "imperva": ("x-iinfo", "incap_ses"),
    "f5": ("x-wa-info", "bigip"),
    "barracuda": ("barra",),
}

BLOCK_PHRASES = re.compile(
    r"access denied|request blocked|web application firewall|security policy|"
    r"bot detected|automated request|incapsula|cf-error|attention required|"
    r"you have been blocked|forbidden by policy", re.I)


def detect(resp):
    if resp is None:
        return {"blocked": False, "vendor": "", "reason": "no response"}
    headers = " ".join(f"{k}:{v}" for k, v in (resp.headers or {}).items()).lower()
    vendor = ""
    for name, needles in VENDOR_HEADERS.items():
        if any(n in headers for n in needles):
            vendor = name
            break
    phrase = bool(BLOCK_PHRASES.search(resp.text or ""))
    status = resp.status_code
    blocked = status in (403, 406, 429, 503) and (bool(vendor) or phrase)
    reason = f"HTTP {status}"
    if vendor:
        reason += f" vendor={vendor}"
    if phrase:
        reason += " block-page"
    return {"blocked": blocked, "vendor": vendor, "reason": reason}


def is_blocked(resp):
    return detect(resp)["blocked"]
