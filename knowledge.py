#!/usr/bin/env python3
"""knowledge.py - map finding classes to CWE / WSTG / remediation.

Compact, local reference table. It does not replace a tester's judgement; it
makes every report consistent and gives the retester/triage stage a shared
vocabulary.
"""

GUIDE = {
    "access-control": {
        "cwe": "CWE-639",
        "wstg": ["WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-04"],
        "fix": "Enforce object ownership and role checks server-side on every "
               "request; never trust an object id or tenant id from the client.",
    },
    "auth-bypass": {
        "cwe": "CWE-287",
        "wstg": ["WSTG-ATHN-01", "WSTG-ATHN-04", "WSTG-ATHZ-01"],
        "fix": "Require authentication on every protected route and fail closed "
               "when the session is missing or malformed.",
    },
    "jwt": {
        "cwe": "CWE-347",
        "wstg": ["WSTG-SESS-10", "WSTG-ATHN-04"],
        "fix": "Pin the accepted algorithm, verify the signature with a strong "
               "secret/key, and enforce exp/aud/iss.",
    },
    "sqli": {
        "cwe": "CWE-89",
        "wstg": ["WSTG-INPV-05"],
        "fix": "Use parameterised queries; never concatenate request data into SQL.",
    },
    "xss": {
        "cwe": "CWE-79",
        "wstg": ["WSTG-INPV-01", "WSTG-INPV-02"],
        "fix": "Context-aware output encoding plus a restrictive CSP; avoid raw "
               "HTML sinks for untrusted data.",
    },
    "ssrf": {
        "cwe": "CWE-918",
        "wstg": ["WSTG-INPV-19"],
        "fix": "Allowlist egress destinations and block link-local/metadata ranges.",
    },
    "mass-assignment": {
        "cwe": "CWE-915",
        "wstg": ["WSTG-BUSL-09"],
        "fix": "Bind only an explicit allowlist of fields; never merge the raw "
               "request body into a model.",
    },
    "path-traversal": {
        "cwe": "CWE-22",
        "wstg": ["WSTG-ATHZ-01", "WSTG-INPV-01"],
        "fix": "Resolve paths against a fixed root and reject traversal sequences "
               "after canonicalisation.",
    },
    "cors": {
        "cwe": "CWE-942",
        "wstg": ["WSTG-CLNT-11"],
        "fix": "Reflect only exact allowlisted origins; do not combine a wildcard "
               "or reflected origin with credentials.",
    },
    "race": {
        "cwe": "CWE-362",
        "wstg": ["WSTG-BUSL-04"],
        "fix": "Make check-and-act atomic with a lock, unique constraint, or "
               "idempotency key.",
    },
    "dependency-confusion": {
        "cwe": "CWE-427",
        "wstg": ["WSTG-CONF-03", "WSTG-CONF-04"],
        "fix": "Use a private registry or scoped names, pin and verify package "
               "ownership, and prefer lockfiles with integrity checks.",
    },
    "cloud-identity": {
        "cwe": "CWE-200",
        "wstg": ["WSTG-CONF-01", "WSTG-CONF-02"],
        "fix": "Apply least privilege to tokens and app roles; restrict directory "
               "read and guest invitation settings to business need.",
    },
    "exposure": {
        "cwe": "CWE-200",
        "wstg": ["WSTG-INFO-01", "WSTG-INFO-05", "WSTG-CONF-02"],
        "fix": "Remove the file/endpoint from production or require authorization; "
               "never expose debug/config data.",
    },
    "open-redirect": {
        "cwe": "CWE-601",
        "wstg": ["WSTG-CLNT-04"],
        "fix": "Allowlist redirect targets; do not accept absolute URLs from input.",
    },
    "crlf": {
        "cwe": "CWE-113",
        "wstg": ["WSTG-INPV-15"],
        "fix": "Reject CR/LF in header-bound values and use the framework's header API.",
    },
    "vulnerable-component": {
        "cwe": "CWE-1395",
        "wstg": ["WSTG-CONF-01", "WSTG-CONF-02"],
        "fix": "Patch or replace the affected component; verify the exact version "
               "and build against the vendor advisory.",
    },
    "misconfig": {
        "cwe": "CWE-16",
        "wstg": ["WSTG-CONF-01", "WSTG-CONF-07"],
        "fix": "Disable debug surfaces and apply secure defaults per environment.",
    },
    "command-injection": {
        "cwe": "CWE-78",
        "wstg": ["WSTG-INPV-12"],
        "fix": "Avoid shell interpretation; pass argument arrays and allowlist input.",
    },
    "deserialization": {
        "cwe": "CWE-502",
        "wstg": ["WSTG-INPV-11"],
        "fix": "Do not deserialize untrusted data; use signed, typed formats.",
    },
    "file-upload": {
        "cwe": "CWE-434",
        "wstg": ["WSTG-BUSL-09"],
        "fix": "Validate content, store outside the web root, and never execute "
               "uploaded files.",
    },
    "defi-slippage": {
        "cwe": "CWE-20",
        "wstg": [],
        "fix": "Require a caller-supplied minimum output and a deadline; never "
               "default minOut/amountOutMin to zero.",
    },
    "defi-oracle": {
        "cwe": "CWE-672",
        "wstg": [],
        "fix": "Reject stale or incomplete rounds (updatedAt freshness, "
               "answeredInRound >= roundId) and bound acceptable deviation.",
    },
    "defi-accounting": {
        "cwe": "CWE-682",
        "wstg": [],
        "fix": "Book measured balances, guard zero-supply reward updates, seed "
               "dead shares, and round consistently against the user.",
    },
    "defi-init": {
        "cwe": "CWE-665",
        "wstg": [],
        "fix": "Guard one-time initialisation with an initializer flag and an "
               "authorised caller, and avoid re-initialisable account paths.",
    },
    "solana-account": {
        "cwe": "CWE-345",
        "wstg": [],
        "fix": "Assert owner, discriminator and PDA seeds; reject zeroed "
               "accounts and bind child accounts to their parent with has_one.",
    },
    "defi-access-control": {
        "cwe": "CWE-862",
        "wstg": [],
        "fix": "Authorise every fund-moving path (pause, crank, settle) and "
               "bind privileged actions to an expected signer/authority.",
    },
    "token-2022": {
        "cwe": "CWE-840",
        "wstg": [],
        "fix": "Account for Token-2022 transfer fees and read the actual "
               "received amount before crediting balances.",
    },
}


# MITRE ATT&CK (Enterprise) mapping. IDs/tactics are stable public identifiers.
# This is methodology metadata, not a claim that the finding is an APT technique.
ATTACK = {
    "access-control": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1078", "Valid Accounts", "Privilege Escalation"),
    ],
    "auth-bypass": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1078", "Valid Accounts", "Defense Evasion"),
    ],
    "jwt": [
        ("T1550.001", "Use Alternate Authentication Material: Application Access Token", "Defense Evasion"),
        ("T1078", "Valid Accounts", "Persistence"),
    ],
    "sqli": [("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "xss": [
        ("T1059.007", "Command and Scripting Interpreter: JavaScript", "Execution"),
        ("T1185", "Browser Session Hijacking", "Collection"),
    ],
    "ssrf": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1090", "Proxy", "Command and Control"),
    ],
    "mass-assignment": [("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "path-traversal": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1083", "File and Directory Discovery", "Discovery"),
    ],
    "cors": [
        ("T1185", "Browser Session Hijacking", "Collection"),
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    ],
    "race": [("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "exposure": [
        ("T1213", "Data from Information Repositories", "Collection"),
        ("T1083", "File and Directory Discovery", "Discovery"),
    ],
    "open-redirect": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1566.002", "Phishing: Spearphishing Link", "Initial Access"),
    ],
    "crlf": [("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "vulnerable-component": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1203", "Exploitation for Client Execution", "Execution"),
    ],
    "misconfig": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1083", "File and Directory Discovery", "Discovery"),
    ],
    "command-injection": [
        ("T1059", "Command and Scripting Interpreter", "Execution"),
    ],
    "deserialization": [
        ("T1059", "Command and Scripting Interpreter", "Execution"),
        ("T1203", "Exploitation for Client Execution", "Execution"),
    ],
    "file-upload": [
        ("T1505.003", "Server Software Component: Web Shell", "Persistence"),
        ("T1105", "Ingress Tool Transfer", "Command and Control"),
    ],
    "cloud": [
        ("T1552.005", "Unsecured Credentials: Cloud Instance Metadata API", "Credential Access"),
        ("T1526", "Cloud Service Discovery", "Discovery"),
    ],
    "dependency-confusion": [
        ("T1195.001", "Supply Chain Compromise: Compromise Software Dependencies and Development Tools", "Initial Access"),
    ],
    "cloud-identity": [
        ("T1087", "Account Discovery", "Discovery"),
        ("T1526", "Cloud Service Discovery", "Discovery"),
    ],
    "ai": [
        ("T1213", "Data from Information Repositories", "Collection"),
        ("T1552", "Unsecured Credentials", "Credential Access"),
    ],
    "recon": [
        ("T1595", "Active Scanning", "Reconnaissance"),
        ("T1590", "Gather Victim Network Information", "Reconnaissance"),
    ],
    "nmap": [
        ("T1595", "Active Scanning", "Reconnaissance"),
        ("T1592", "Gather Victim Host Information", "Reconnaissance"),
    ],
    "captcha": [("T1136", "Create Account", "Persistence")],
    "shadow_api": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1083", "File and Directory Discovery", "Discovery"),
    ],
    "defi-slippage": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1565", "Data Manipulation", "Impact"),
    ],
    "defi-oracle": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
        ("T1565", "Data Manipulation", "Impact"),
    ],
    "defi-accounting": [("T1565", "Data Manipulation", "Impact")],
    "defi-init": [("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "solana-account": [("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "defi-access-control": [
        ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    ],
    "token-2022": [("T1565", "Data Manipulation", "Impact")],
}

TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]


def attacks_for(finding):
    cls = str(finding.get("class") or "")
    module = str(finding.get("module") or "")
    rows = ATTACK.get(cls) or ATTACK.get(module) or []
    return [{"id": tid, "name": name, "tactic": tactic}
            for tid, name, tactic in rows]


def annotate(finding):
    """Add cwe / wstg / remediation / ATT&CK if the class is known."""
    cls = str(finding.get("class") or finding.get("module") or "")
    guide = GUIDE.get(cls)
    attacks = attacks_for(finding)
    if attacks:
        finding.setdefault("attack", attacks)
    if not guide:
        return finding
    finding.setdefault("cwe", guide["cwe"])
    finding.setdefault("wstg", guide["wstg"])
    finding.setdefault("remediation", guide["fix"])
    return finding


def annotate_all(findings):
    return [annotate(dict(f)) for f in findings]


if __name__ == "__main__":
    import json
    import sys
    print(json.dumps(GUIDE, indent=2))
