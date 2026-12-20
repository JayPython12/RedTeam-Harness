#!/usr/bin/env python3
"""threat_model.py - run-scoped threat model and severity calibration.

Answers the questions a report must make explicit before findings:

  * who is the attacker?
  * where are the trust boundaries?
  * what was in scope?
  * what counts as critical for this engagement?

Derived from the scope, selected modules, and observed finding classes. It is a
planning/communication artifact, not a vulnerability claim.
"""
import json
from datetime import datetime, timezone

AUTH_MODULES = {"auth", "authz", "idor", "jwt_audit", "oauth", "oauth_flow",
                "objects", "graphql_authz", "openapi_drive", "flow_engine",
                "race_engine"}
TENANT_MODULES = {"authz", "idor", "objects", "graphql_authz",
                  "openapi_drive"}
SUPPLY_MODULES = {"dep_confusion"}
CLOUD_MODULES = {"cloud", "cloud_id", "ssrf", "ssrf_proof"}
AI_MODULES = {"ai"}
UPLOAD_MODULES = {"upload_xss", "fileupload"}
DATASTORE_MODULES = {"database"}
MOBILE_MODULES = {"mobile"}
ACTIVE_RECON_MODULES = {"subdomains", "ports", "tls", "vhost"}

CALIBRATION = [
    ("CRITICAL", "RCE, cross-tenant data access, authentication bypass, "
                 "or unauthorized fund/asset movement"),
    ("HIGH", "stored XSS with execution, BOLA/BFLA write, SSRF with "
             "credentials, or admin-only action as a lower role"),
    ("MEDIUM", "reflected XSS candidate without browser proof, information "
               "exposure, missing security control with a plausible chain"),
    ("LOW", "hardening gap or policy weakness with no demonstrated impact"),
    ("INFO", "inventory, coverage, or methodology observation"),
]


def _assessment(scope):
    return getattr(scope, "assessment", {}) or {}


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def build(scope, targets, selected_modules, findings, coverage=None):
    modules = set(selected_modules or [])
    assessment = _assessment(scope)
    overrides = assessment.get("threat_model") or {}
    if not isinstance(overrides, dict):
        overrides = {}
    findings = findings or []
    classes = sorted({str(f.get("class") or f.get("module") or "unknown")
                      for f in findings})

    profiles = ["Unauthenticated internet attacker"]
    if modules & AUTH_MODULES:
        profiles.append("Authenticated low-privilege user")
    if modules & TENANT_MODULES:
        profiles.append("Cross-tenant / cross-account user")
    if modules & SUPPLY_MODULES:
        profiles.append("Supply-chain attacker (package registry)")
    if modules & CLOUD_MODULES:
        profiles.append("Cloud/SSRF attacker with internal network reach")
    if modules & AI_MODULES:
        profiles.append("AI tenant user / prompt-injection attacker")
    if modules & UPLOAD_MODULES:
        profiles.append("Upload-capable user")
    if modules & DATASTORE_MODULES:
        profiles.append("External attacker with datastore reach")
    if modules & MOBILE_MODULES:
        profiles.append("Local attacker with the mobile package")
    if modules & ACTIVE_RECON_MODULES:
        profiles.append("External attacker enumerating exposed services")

    profiles += _as_list(overrides.get("attacker_profiles"))
    profiles = list(dict.fromkeys(profiles))

    boundaries = ["Internet -> target"]
    if modules & (TENANT_MODULES | {"auth"}):
        boundaries.append("Tenant -> tenant and user -> admin")
    if modules & {"ssrf", "ssrf_proof", "cloud", "cloud_id", "protocol"}:
        boundaries.append("Target -> internal services and cloud metadata")
    if modules & SUPPLY_MODULES:
        boundaries.append("Build pipeline -> public package registry")
    if modules & AI_MODULES:
        boundaries.append("Model -> tools, RAG sources, and tenant data")
    if modules & UPLOAD_MODULES:
        boundaries.append("Upload storage -> web execution context")
    if modules & DATASTORE_MODULES:
        boundaries.append("Internet -> exposed datastore")
    if modules & MOBILE_MODULES:
        boundaries.append("App package -> embedded secrets and exported components")
    if modules & ACTIVE_RECON_MODULES:
        boundaries.append("Internet -> exposed DNS, ports, and virtual hosts")
    if modules & {"oauth", "oauth_flow", "protocol"}:
        boundaries.append("Target -> third-party identity/provider")

    boundaries += _as_list(overrides.get("trust_boundaries"))
    boundaries = list(dict.fromkeys(boundaries))

    critical_assets = _as_list(overrides.get("critical_assets"))
    assumptions = _as_list(overrides.get("assumptions"))
    exclusions = _as_list(overrides.get("exclusions"))
    severity_notes = _as_list(overrides.get("severity_notes"))

    calibration = {level: meaning for level, meaning in CALIBRATION}
    for level, meaning in (overrides.get("severity_calibration") or {}).items():
        calibration[str(level).upper()] = str(meaning)

    in_scope = list(getattr(scope, "in_scope", []) or [])
    unscoped = bool(getattr(scope, "unscoped", False))
    surface = {
        "targets": list(targets or []),
        "scope_mode": "unscoped" if unscoped else "scoped",
        "in_scope": in_scope,
        "assessment_type": assessment.get("type", "security assessment"),
        "client": assessment.get("client", "(internal)"),
        "modules": sorted(modules),
        "finding_classes": classes,
    }
    if coverage is not None:
        surface["coverage_outcomes"] = coverage.outcome_summary()
        surface["request_coverage"] = coverage.summary()

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engagement": getattr(scope, "engagement", "") if scope else "",
        "assessment": assessment,
        "attacker_profiles": profiles,
        "trust_boundaries": boundaries,
        "attack_surface": surface,
        "critical_assets": critical_assets,
        "assumptions": assumptions,
        "exclusions": exclusions,
        "severity_notes": severity_notes,
        "severity_calibration": [
            {"level": level, "meaning": calibration[level]}
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        ],
    }


def save(model, directory):
    path = f"{directory}/threat_model.json"
    with open(path, "w") as fh:
        json.dump(model, fh, indent=2)
    return path


def render_section(model):
    lines = ["## Threat Model", "",
             f"**Attacker profiles:** {', '.join(model['attacker_profiles'])}",
             ""]
    if model.get("critical_assets"):
        lines += ["### Critical assets", ""]
        lines += [f"- {asset}" for asset in model["critical_assets"]]
        lines.append("")
    lines += ["### Trust boundaries", ""]
    for boundary in model["trust_boundaries"]:
        lines.append(f"- {boundary}")
    if model.get("assumptions"):
        lines += ["", "### Assumptions", ""]
        lines += [f"- {item}" for item in model["assumptions"]]
    if model.get("exclusions"):
        lines += ["", "### Exclusions", ""]
        lines += [f"- {item}" for item in model["exclusions"]]
    surface = model["attack_surface"]
    lines += ["", "### Attack surface", "",
              f"- **Targets:** {', '.join(surface['targets']) or '(none)'}",
              f"- **Scope mode:** {surface.get('scope_mode', 'scoped')}",
              f"- **In scope:** {', '.join(surface['in_scope']) or ('(open — no host allowlist)' if surface.get('scope_mode') == 'unscoped' else '(none)')}",
              f"- **Assessment type:** {surface['assessment_type']}",
              f"- **Modules selected:** {len(surface['modules'])}",
              f"- **Finding classes:** {', '.join(surface['finding_classes']) or '(none)'}",
              "", "### Severity calibration", "",
              "| Level | Meaning |", "|---|---|"]
    for row in model["severity_calibration"]:
        lines.append(f"| {row['level']} | {row['meaning']} |")
    if model.get("severity_notes"):
        lines += ["", "### Client severity notes", ""]
        lines += [f"- {note}" for note in model["severity_notes"]]
    if surface.get("coverage_outcomes"):
        lines += ["", "### Coverage outcomes", ""]
        lines.append(", ".join(f"{k}={v}" for k, v in
                               surface["coverage_outcomes"].items()))
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    print(render_section(json.loads(open(sys.argv[1]).read())))
