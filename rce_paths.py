#!/usr/bin/env python3
"""rce_paths.py - map observed primitives to RCE escalation paths.

The checklist this mirrors: dependency confusion, upload, SQLi, LFI, SSRF,
XXE, command injection, deserialization, SSTI. It does not execute an exploit;
it tells the assessor which primitive was observed and what must be verified
next to turn it into code execution.
"""
import re

CLASSES = {
    "dependency-confusion": {
        "label": "Dependency confusion",
        "next": "Register the unclaimed package name in the public registry and "
                "observe install-time execution / lockfile resolution.",
        "prereq": "private name missing from the public registry; install path "
                  "prefers the public registry",
    },
    "file-upload": {
        "label": "File upload",
        "next": "Confirm server-side execution (not just source disclosure), "
                "then a web shell or engine config write.",
        "prereq": "uploaded file is stored in an executable path and the "
                  "extension/MIME filter can be bypassed",
    },
    "sqli": {
        "label": "SQL injection",
        "next": "DB-specific escalation: stacked queries, INTO OUTFILE, UDF, "
                "xp_cmdshell, or COPY ... PROGRAM.",
        "prereq": "write/stacked-query capability and sufficient DB privileges",
    },
    "path-traversal": {
        "label": "LFI / path traversal",
        "next": "Log poisoning, PHP wrappers, session-file planting, or "
                "include of an attacker-controlled file.",
        "prereq": "include/read primitive plus a writable log/session/temp path",
    },
    "ssrf": {
        "label": "SSRF",
        "next": "Gopher to Redis/FastCGI/Docker, cloud metadata credentials, "
                "or an internal admin RCE surface.",
        "prereq": "egress to an internal service with a command-capable "
                  "protocol handler",
    },
    "xxe": {
        "label": "XXE",
        "next": "PHP expect wrapper, filter chains, or SSRF to an internal "
                "command service.",
        "prereq": "external entity resolution plus a dangerous wrapper or "
                  "internal target",
    },
    "command-injection": {
        "label": "Command injection",
        "next": "Direct execution; move from canary output to a minimal "
                "post-exploitation check, then clean up.",
        "prereq": "command separator reaches a shell; output or timing oracle",
    },
    "deserialization": {
        "label": "Insecure deserialization",
        "next": "Gadget chain for the exact library/version, then a canary "
                "callback or command.",
        "prereq": "known gadget chain and a reachable deserialization sink",
    },
    "ssti": {
        "label": "SSTI",
        "next": "Engine-specific RCE (Jinja2/Twig/Freemarker/Mako) using the "
                "documented sandbox escape.",
        "prereq": "template evaluation of user input and an engine with a "
                  "known escape",
    },
}

TITLE_HINTS = [
    ("ssti", r"\bssti\b|template injection"),
    ("xxe", r"\bxxe\b|xml external entit"),
    ("command-injection", r"command injection|shell injection|os command"),
    ("deserialization", r"deserial|pickle|viewstate|ysoserial"),
    ("path-traversal", r"traversal|\blfi\b|file read"),
    ("ssrf", r"\bssrf\b|server-side request"),
    ("sqli", r"sql injection|nosql injection"),
    ("file-upload", r"web shell|upload.*execut|file upload"),
    ("dependency-confusion", r"dependency confusion|unregistered package"),
]


def _keys(finding):
    keys = set()
    cls = str(finding.get("class") or "")
    module = str(finding.get("module") or "")
    blob = f"{finding.get('title', '')} {finding.get('detail', '')}"
    for key in (cls, module):
        if key in CLASSES:
            keys.add(key)
    for key, pattern in TITLE_HINTS:
        if re.search(pattern, blob, re.I):
            keys.add(key)
    return keys


def coverage(findings):
    rows = []
    for key, meta in CLASSES.items():
        matched = []
        for finding in findings:
            if key in _keys(finding):
                matched.append(finding)
        rows.append({
            "key": key,
            "label": meta["label"],
            "observed": bool(matched),
            "evidence": [f.get("id") or f.get("title") for f in matched][:5],
            "next": meta["next"],
            "prereq": meta["prereq"],
        })
    return rows


def render_report_section(findings):
    rows = coverage(findings)
    lines = [
        "## RCE Escalation Paths",
        "",
        "> Primitives observed in this engagement and the next verification "
        "step. This is not a claim that RCE was achieved.",
        "",
        "| RCE class | Observed | Evidence | Next step |",
        "|---|---|---|---|",
    ]
    for row in rows:
        evidence = ", ".join(str(x) for x in row["evidence"]) if row["evidence"] else "-"
        lines.append(f"| {row['label']} | "
                     f"{'yes' if row['observed'] else 'no'} | {evidence} | "
                     f"{row['next']} |")
    observed = [r for r in rows if r["observed"]]
    lines += ["", "### Prerequisites for observed chains", ""]
    if not observed:
        lines.append("No RCE-relevant primitive was observed.")
    else:
        for row in observed:
            lines.append(f"- **{row['label']}** — {row['prereq']}")
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    import json
    import sys
    print(render_report_section(json.loads(open(sys.argv[1]).read())
                                if len(sys.argv) > 1 else []))
