#!/usr/bin/env python3
"""profiles.py - curated module sets.

"stable" contains modules with a dedicated behavioural suite and a track record
on the local eval/labs. "all" keeps every module, including config-heavy and
experimental probes.
"""
STABLE = [
    "authz", "idor", "jwt_audit", "injection", "discovery", "coverage_fuzz",
    "openapi_drive", "graphql_authz", "flow_engine", "race_engine", "ssrf_proof",
    "oauth_flow", "shadow_api", "ai_app", "wordpress", "creds", "cors",
    "fileupload", "recon", "api_advanced", "business_logic", "deserialization",
    "oauth_sso", "framework", "infra", "cloud", "agent_binding", "desync",
    "objects", "cloud_id", "xss_context", "xss_multi", "dom_xss",
    "upload_xss", "csp", "cmd_injection", "dep_confusion",
]
EXPERIMENTAL = ["defi", "defi_adv", "defi_poc", "protocol", "websocket",
                "cache_poison", "nextjs_rce", "race_smuggling"]


def select(profile, modules, explicit=False):
    if profile == "all":
        return list(modules)
    chosen = [m for m in modules if m in STABLE]
    if explicit:
        skipped = [m for m in modules if m not in STABLE]
        if skipped:
            print(f"[PROFILE] stable: skipping {', '.join(skipped)} "
                  f"(use --profile all)")
    return chosen
