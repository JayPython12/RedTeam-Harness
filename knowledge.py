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
}


def annotate(finding):
    """Add cwe / wstg / remediation if the class is known."""
    cls = str(finding.get("class") or finding.get("module") or "")
    guide = GUIDE.get(cls)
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
