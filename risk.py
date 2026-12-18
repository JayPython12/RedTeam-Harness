#!/usr/bin/env python3
"""Risk classification for harness modules and actions.

The harness is not "safe" just because a module is read-mostly.  This module
assigns a coarse risk class to every module, with config-aware escalation for
modules that become state-changing only when their JSON config is supplied.

Classes are ordered from least to most invasive for reporting, but permission
checks are exact sets: a mission that allows ``read`` does not implicitly allow
``state_change``.
"""
from __future__ import annotations

import argparse
import json
import sys

RISK_ORDER = (
    "read",
    "oob",
    "credential",
    "state_change",
    "financial",
    "destructive",
    "exfil",
)

RISK_DESCRIPTIONS = {
    "read": "read-only requests; no target state is intentionally changed",
    "oob": "out-of-band callbacks or third-party interaction",
    "credential": "credential/token handling, login, or secret discovery",
    "state_change": "creates, updates, uploads, or otherwise changes target state",
    "financial": "moves or simulates value, DeFi state, or financial records",
    "destructive": "may execute code, delete data, or destabilize the target",
    "exfil": "extracts sensitive data beyond the minimum needed for proof",
}

# Conservative defaults.  Unknown modules are treated as state-changing.
MODULE_RISK = {
    # Recon / analysis / read-only
    "recon": "read",
    "discovery": "read",
    "coverage_fuzz": "read",
    "openapi_drive": "read",
    "api_advanced": "state_change",
    "graphql_authz": "read",
    "paths": "read",
    "cors": "read",
    "framework": "state_change",
    "protocol": "state_change",
    "cloud": "state_change",
    "cloud_id": "credential",
    "infra": "read",
    "wordpress": "state_change",
    "csp": "read",
    "injection": "state_change",
    "idor": "read",
    "agent_binding": "read",
    "dep_confusion": "read",
    "sqli": "read",
    "xss_context": "read",
    "dom_xss": "read",
    "bizlogic": "state_change",
    # OOB
    "ssrf": "oob",
    "ssrf_proof": "oob",
    # Credentials
    "auth": "credential",
    "creds": "credential",
    "jwt_audit": "credential",
    "oauth": "credential",
    "oauth_flow": "credential",
    "oidc": "read",
    "database": "read",
    "mobile": "credential",
    "recon_api": "oob",
    "subdomains": "read",
    "ports": "read",
    "tls": "read",
    "vhost": "read",
    # State-changing by nature
    "authz": "read",          # escalated when an authz config is supplied
    "race": "state_change",
    "race_engine": "read",    # escalated when a race config is supplied
    "websocket": "state_change",
    "desync": "state_change",
    "cache_poison": "state_change",
    "fileupload": "read",     # escalated when an upload config is supplied
    "flow_engine": "read",    # escalated when a flow config is supplied
    "offchain": "read",       # escalated when an offchain config is supplied
    "csrf": "read",           # escalated when a csrf config is supplied
    "captcha": "read",        # escalated when a captcha config is supplied
    "waf": "read",            # escalated when a waf config is supplied
    "shadow_api": "read",     # escalated when a shadow config is supplied
    "xss": "read",            # escalated when a stored-XSS config is supplied
    "xss_multi": "read",      # escalated when a config is supplied
    "upload_xss": "state_change",
    "objects": "state_change",
    "ai": "read",             # escalated when an AI config is supplied
    # Value / code execution
    "defi": "financial",
    "defi_adv": "financial",
    "defi_poc": "financial",
    "cmd_injection": "destructive",
    "deser": "destructive",
    "nextjs_rce": "destructive",
}

# Modules that are read-only until the matching argparse attribute is provided.
CONFIG_MODULES = {
    "authz": "authz",
    "fileupload": "upload",
    "flow_engine": "flow",
    "offchain": "offchain",
    "race_engine": "race",
    "csrf": "csrf",
    "captcha": "captcha",
    "waf": "waf",
    "shadow_api": "shadow",
    "xss": "xss",
    "xss_multi": "xss_multi",
    "ai": "ai",
}


def normalize_risk(value):
    text = str(value or "").strip().lower().replace("-", "_")
    aliases = {
        "readonly": "read",
        "read_only": "read",
        "state": "state_change",
        "write": "state_change",
        "statechange": "state_change",
        "auth": "credential",
        "creds": "credential",
        "secret": "credential",
        "money": "financial",
        "finance": "financial",
        "rce": "destructive",
        "destructive": "destructive",
        "exfiltration": "exfil",
    }
    text = aliases.get(text, text)
    if text and text not in RISK_ORDER:
        raise ValueError(f"unknown risk class: {value!r}")
    return text


def normalize_many(values):
    if isinstance(values, str):
        values = [part.strip() for part in values.split(",") if part.strip()]
    out = set()
    for value in (values or []):
        norm = normalize_risk(value)
        if norm:
            out.add(norm)
    return out


def max_risk(*risks):
    known = [normalize_risk(r) for r in risks if r]
    if not known:
        return "read"
    return max(known, key=RISK_ORDER.index)


def risk_for_module(name, args=None):
    """Return the risk class for a module, escalating on active config."""
    name = str(name or "").strip().lower()
    base = MODULE_RISK.get(name, "state_change")
    attr = CONFIG_MODULES.get(name)
    if attr and args is not None and getattr(args, attr, None):
        base = max_risk(base, "state_change")
    return base


def permits(risk, allowed):
    return normalize_risk(risk) in {normalize_risk(item) for item in (allowed or [])}


def table():
    return {name: risk_for_module(name) for name in sorted(MODULE_RISK)}


def _main(argv=None):
    parser = argparse.ArgumentParser(description="Classify harness module risk.")
    parser.add_argument("--module", nargs="+", help="module name(s), comma-separated")
    parser.add_argument("--mission", help="mission YAML/JSON for permission checks")
    parser.add_argument("--list", action="store_true", help="list known modules")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    if args.list or not args.module:
        if not args.json:
            print(f"{'module':28} risk")
            for name, risk in table().items():
                print(f"{name:28} {risk}")
            print("\nRisk classes:", ", ".join(RISK_ORDER))
        else:
            print(json.dumps({"modules": table(), "classes": list(RISK_ORDER)}, indent=2))
        return 0

    names = []
    for item in args.module:
        names.extend(part.strip() for part in str(item).split(",") if part.strip())

    allowed = None
    if args.mission:
        import mission
        m = mission.Mission.load(args.mission)
        allowed = set(m.allowed_risk)

    out = []
    for name in names:
        risk = risk_for_module(name)
        entry = {"module": name, "risk": risk}
        if allowed is not None:
            entry["allowed"] = risk in allowed
        out.append(entry)
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        for entry in out:
            suffix = ""
            if "allowed" in entry:
                suffix = " [allowed]" if entry["allowed"] else " [DENIED]"
            print(f"{entry['module']:28} {entry['risk']}{suffix}")
    return 0 if all(entry.get("allowed", True) for entry in out) else 1


if __name__ == "__main__":
    sys.exit(_main())
