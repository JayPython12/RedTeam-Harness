#!/usr/bin/env python3
"""methodology.py - proven-methodology framing and playbooks.

Sources (methodology only, no code copied):

  * MITRE ATT&CK (attack-stix-data)
  * OWASP WSTG / OWASP API Security Top 10 (2023)
  * MITRE Caldera adversary profiles (phase ordering)
  * Atomic Red Team (one reproducible test per technique)
  * HackTricks / PayloadsAllTheThings / SecLists (payload + checklist ideas)

The goal is consistent coverage language: every finding maps to a CWE, a WSTG
scenario, an ATT&CK technique and an OWASP API Top 10 category.
"""
import json
from pathlib import Path

import yaml

import knowledge

API_TOP10 = {
    "API1": {
        "name": "Broken Object Level Authorization",
        "modules": {"authz", "idor", "graphql_authz", "openapi_drive", "objects"},
        "classes": {"access-control"},
    },
    "API2": {
        "name": "Broken Authentication",
        "modules": {"auth", "jwt_audit", "oauth", "oauth_flow", "captcha"},
        "classes": {"auth-bypass", "jwt"},
    },
    "API3": {
        "name": "Broken Object Property Level Authorization",
        "modules": {"auth", "api_advanced", "graphql_authz", "coverage_fuzz"},
        "classes": {"mass-assignment"},
    },
    "API4": {
        "name": "Unrestricted Resource Consumption",
        "modules": {"api_advanced", "race", "race_engine"},
        "classes": {"race"},
    },
    "API5": {
        "name": "Broken Function Level Authorization",
        "modules": {"authz", "graphql_authz", "openapi_drive", "objects"},
        "classes": {"access-control"},
    },
    "API6": {
        "name": "Unrestricted Access to Sensitive Business Flows",
        "modules": {"flow_engine", "bizlogic", "race_engine"},
        "classes": set(),
    },
    "API7": {
        "name": "Server Side Request Forgery",
        "modules": {"ssrf", "ssrf_proof", "cloud"},
        "classes": {"ssrf"},
    },
    "API8": {
        "name": "Security Misconfiguration",
        "modules": {"cors", "infra", "framework", "creds", "paths",
                    "wordpress", "waf", "captcha", "csp", "upload_xss",
                    "cmd_injection", "database", "mobile", "tls"},
        "classes": {"cors", "misconfig", "exposure", "open-redirect", "crlf",
                    "xss"},
    },
    "API9": {
        "name": "Improper Inventory Management",
        "modules": {"shadow_api", "paths", "discovery", "recon", "nmap",
                    "cloud_id", "dep_confusion", "recon_api", "subdomains",
                    "ports", "tls", "vhost"},
        "classes": {"cloud-identity"},
    },
    "API10": {
        "name": "Unsafe Consumption of APIs",
        "modules": {"ai", "protocol", "deser"},
        "classes": set(),
    },
}

FRAMEWORKS = ["OWASP WSTG", "OWASP API Security Top 10 (2023)",
              "MITRE ATT&CK Enterprise", "PTES phases"]


def categories_for(finding):
    """OWASP API Top 10 categories a finding belongs to."""
    module = str(finding.get("module") or "")
    cls = str(finding.get("class") or "")
    out = []
    for key, meta in API_TOP10.items():
        if module in meta["modules"] or cls in meta["classes"]:
            out.append(key)
    return out


def annotate_findings(findings):
    for finding in findings:
        if not finding.get("api_top10"):
            finding["api_top10"] = categories_for(finding)
    return findings


def playbook(path):
    """Load and validate a playbook YAML file."""
    data = yaml.safe_load(Path(path).read_text()) or {}
    if not isinstance(data, dict):
        raise ValueError("playbook must be a mapping")
    phases = data.get("phases")
    if not isinstance(phases, list) or not phases:
        raise ValueError("playbook needs a non-empty phases list")
    seen = []
    for phase in phases:
        if not isinstance(phase, dict):
            raise ValueError("each phase must be a mapping")
        if not phase.get("name"):
            raise ValueError("each phase needs a name")
        modules = phase.get("modules")
        if not isinstance(modules, list) or not modules:
            raise ValueError(f"phase {phase['name']!r} needs modules")
        if any(not isinstance(m, str) or not m for m in modules):
            raise ValueError(f"phase {phase['name']!r} has an invalid module")
        seen.extend(modules)
    data["_modules"] = seen
    return data


def ordered_modules(data, known):
    """Flatten phases into a de-duplicated module order; reject unknown names."""
    known = set(known)
    ordered, unknown = [], []
    for module in data.get("_modules") or []:
        if module not in known:
            unknown.append(module)
            continue
        if module not in ordered:
            ordered.append(module)
    if unknown:
        raise ValueError("unknown modules in playbook: " + ", ".join(unknown))
    return ordered


def summarize(data):
    return " -> ".join(
        f"{p['name']}({','.join(p['modules'])})" for p in data.get("phases") or [])


def attack_coverage(findings):
    """Tactic rows with observed techniques and distinct finding counts."""
    rows = {tactic: {"techniques": set(), "findings": set()}
            for tactic in knowledge.TACTIC_ORDER}
    for finding in findings:
        attacks = finding.get("attack") or knowledge.attacks_for(finding)
        fid = finding.get("id") or finding.get("fingerprint") or id(finding)
        for item in attacks:
            tactic = item.get("tactic")
            if tactic not in rows:
                continue
            rows[tactic]["techniques"].add(item.get("id"))
            rows[tactic]["findings"].add(fid)
    return [{"tactic": tactic,
             "techniques": sorted(rows[tactic]["techniques"]),
             "findings": len(rows[tactic]["findings"])}
            for tactic in knowledge.TACTIC_ORDER]


def api_coverage(findings, selected_modules=None):
    selected = set(selected_modules or [])
    counts = {key: 0 for key in API_TOP10}
    for finding in findings:
        for key in (finding.get("api_top10") or categories_for(finding)):
            counts[key] = counts.get(key, 0) + 1
    rows = []
    for key, meta in API_TOP10.items():
        exercised = bool(selected & meta["modules"]) or counts[key] > 0
        status = ("finding" if counts[key] else
                  "tested" if exercised else "not tested")
        rows.append({"id": key, "name": meta["name"], "status": status,
                     "findings": counts[key]})
    return rows


def render_report_section(findings, selected_modules=None):
    lines = ["## Methodology Coverage", "",
             f"**Frameworks:** {', '.join(FRAMEWORKS)}", "",
             "### MITRE ATT&CK", "",
             "| Tactic | Techniques | Findings |", "|---|---|---|"]
    for row in attack_coverage(findings):
        if not row["techniques"]:
            continue
        lines.append(f"| {row['tactic']} | {', '.join(row['techniques'])} "
                     f"| {row['findings']} |")
    if lines[-1] == "|---|---|---|":
        lines.append("| (none observed) | - | 0 |")

    lines += ["", "### OWASP API Security Top 10 (2023)", "",
              "| ID | Category | Status | Findings |", "|---|---|---|---|"]
    for row in api_coverage(findings, selected_modules):
        lines.append(f"| {row['id']} | {row['name']} | {row['status']} "
                     f"| {row['findings']} |")
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    print(json.dumps(API_TOP10, indent=2, default=list))
