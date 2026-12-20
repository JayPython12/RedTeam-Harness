#!/usr/bin/env python3
"""
harness.py - Red Team Pentest Harness
Main orchestrator for web app / DeFi / API pentesting

Usage:
  python3 harness.py -t example.com
  python3 harness.py -t example.com --modules recon,cors,ssrf
  python3 harness.py -t https://app.defi.com --jwt <token> --defi
  python3 harness.py -f targets.txt --full
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin

import requests

import scope as scope_mod
import audit
import mission as mission_mod
import risk
import tools as tools_mod
import targets as targets_mod

# Ensure modules dir is in path
sys.path.insert(0, str(Path(__file__).parent / "modules"))

import recon as recon_mod
import api_auth_bypass as auth_mod
import ssrf as ssrf_mod
import idor as idor_mod
import cors as cors_mod
import defi as defi_mod
import injection as injection_mod
import api_advanced as api_advanced_mod
import infra as infra_mod
import race_smuggling as race_mod
import business_logic as bizlogic_mod
import deserialization as deser_mod
import oauth_sso as oauth_mod
import oidc as oidc_mod
import fileupload as fileupload_mod
import cloud_container as cloud_mod
import websocket_attacks as ws_mod
import framework_misconfig as framework_mod
import credential_exposure as creds_mod
import protocol_attacks as protocol_mod
import defi_advanced as defi_adv_mod
import defi_poc as defi_poc_mod
import offchain_authz as offchain_mod
import desync as desync_mod
import cache_poison as cache_poison_mod
import nextjs_rce as nextjs_rce_mod
import agent_binding as agent_binding_mod
import authz as authz_mod
import race_engine as race_engine_mod
import graphql_authz as graphql_authz_mod
import flow_engine as flow_engine_mod
import ssrf_proof as ssrf_proof_mod
import jwt_audit as jwt_audit_mod
import discovery as discovery_mod
import oauth_flow as oauth_flow_mod
import coverage_fuzz as coverage_fuzz_mod
import openapi_drive as openapi_drive_mod
import shadow_api as shadow_mod
import ai_app as ai_mod
import database as database_mod
import mobile as mobile_mod
import recon_api as recon_api_mod
import subdomains as subdomains_mod
import ports as ports_mod
import tls as tls_mod
import vhost as vhost_mod
import blind_xss as blind_xss_mod
import path_probe as path_probe_mod
import csrf as csrf_mod
import waf_evolve as waf_mod
import captcha as captcha_mod
import sqli_extract as sqli_extract_mod
import cloud_identity as cloud_id_mod
import object_factory as objects_mod
import xss_context as xss_context_mod
import xss_multi as xss_multi_mod
import dom_xss as dom_xss_mod
import upload_xss as upload_xss_mod
import csp_audit as csp_mod
import command_injection as cmd_mod
import dependency_confusion as dep_mod
import wordpress as wordpress_mod
import baas_anon as baas_mod
import findings as findings_mod
import coverage as coverage_mod
import noise as noise_mod
import redact
import profiles as profiles_mod
import planner as planner_mod
import oob as oob_mod
import soft404
import methodology
import attack_graph
import rce_paths
import ledger
import threat_model
import provenance as provenance_mod
import exposure as exposure_mod
import cve_correlate as cve_mod


BANNER = """
\033[1;31m
 ██████╗ ███████╗██████╗ ████████╗███████╗ █████╗ ███╗   ███╗
 ██╔══██╗██╔════╝██╔══██╗╚══██╔══╝██╔════╝██╔══██╗████╗ ████║
 ██████╔╝█████╗  ██║  ██║   ██║   █████╗  ███████║██╔████╔██║
 ██╔══██╗██╔══╝  ██║  ██║   ██║   ██╔══╝  ██╔══██║██║╚██╔╝██║
 ██║  ██║███████╗██████╔╝   ██║   ███████╗██║  ██║██║ ╚═╝ ██║
 ╚═╝  ╚═╝╚══════╝╚═════╝    ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝
\033[0m
 \033[1;33mWeb / API / DeFi Red Team Harness\033[0m
 \033[0;37mFor authorized pentesting only. Use responsibly.\033[0m
"""

MODULES = {
    "desync":       ("HTTP desync: CL.TE / TE.CL / CL.0 / TE.TE raw sockets",           desync_mod),
    "defi":         ("DeFi/Web3: RPC, secrets, ABI, oracle, replay, flash loan",      defi_mod),
    "defi_adv":     ("Proxy vulns, permit phishing, multicall reentrancy, bridge, RPC key", defi_adv_mod),
    "offchain":     ("Off-chain auth: digest binding, control APIs, RPC key exposure, REST/WS parity", offchain_mod),
    "creds":        ("Git exposure, .env, backups, admin panels, source maps, Swagger", creds_mod),
    "ssrf":         ("SSRF: metadata endpoints, localhost bypass, protocol smuggling",ssrf_mod),
    "idor":         ("IDOR: ID enum, horizontal privesc, encoded IDs, GraphQL, DeFi", idor_mod),
    "injection":    ("XSS, SQLi, XXE, SSTI, path traversal, CRLF, host header",      injection_mod),
    "recon":        ("Subdomain enum, live host probe, port scan, tech fingerprint",  recon_mod),
    "recon_api":    ("Passive CT/RDAP/DNS/Shodan asset discovery (no target probes)", recon_api_mod),
    "subdomains":   ("Active DNS subdomain brute-force + wildcard detection",        subdomains_mod),
    "ports":        ("Active TCP port scan + service banners + TLS cert expiry",     ports_mod),
    "tls":          ("TLS certificate/SAN/expiry/protocol inventory",                 tls_mod),
    "vhost":        ("Virtual-host discovery via Host-header differential",           vhost_mod),
    "auth":         ("API auth bypass: JWT, method override, mass assignment, OAuth", auth_mod),
    "cors":         ("CORS: reflected origin, null, subdomain bypass, CSRF chain",    cors_mod),
    "api_advanced": ("GraphQL introspection/batch, BOPLA, rate limit, JWT kid, HPP",  api_advanced_mod),
    "infra":        ("Subdomain takeover, S3/GCS, exposed files, headers, TLS, DNS",  infra_mod),
    "race":         ("Race conditions (TOCTOU), HTTP smuggling (CL.TE/TE.CL), cache", race_mod),
    "bizlogic":     ("Neg amounts, price tamper, workflow skip, OTP, session, ATO",   bizlogic_mod),
    "deser":        ("Java/Python pickle/PHP/Node.js deserialization, ViewState",      deser_mod),
    "oauth":        ("PKCE downgrade, state fixation, SAML XSW, SSO linking bypass",  oauth_mod),
    "oidc":         ("OIDC/Keycloak metadata, redirect_uri validation, CORS (read-only)", oidc_mod),
    "fileupload":   ("MIME bypass, polyglot, zip slip, ImageTragick, SVG XXE",         fileupload_mod),
    "cloud":        ("IMDSv2 SSRF, ECS/Lambda/K8s/Docker, container escape, GQL",     cloud_mod),
    "websocket":    ("WS origin bypass, unauth upgrade, replay, SSRF, CSWSH, DoS",    ws_mod),
    "framework":    ("Spring Actuator, Laravel, Django, WP, Drupal, Log4Shell, Struts", framework_mod),
    "protocol":     ("gRPC, WebDAV, SMTP injection, JSONP, JSON interop, HTTP/2",      protocol_mod),
    "defi_poc":     ("Foundry fork-based DeFi PoC runner (needs FORK_RPC+ALLOW_FOUNDRY)", defi_poc_mod),
    "cache_poison": ("Cache poisoning canary, Host-header, cache deception",        cache_poison_mod),
    "nextjs_rce":   ("React2Shell CVE-2025-55182 Next.js Server Action probe",      nextjs_rce_mod),
    "agent_binding":("Agent/session signer↔target binding + replay (payload-driven, owned-only)", agent_binding_mod),
    "authz":        ("Multi-identity BOLA/BFLA/auth-bypass differential (owner/tester/anonymous)", authz_mod),
    "race_engine":  ("Concurrency TOCTOU/double-spend (barrier burst, success invariant)", race_engine_mod),
    "graphql_authz":("GraphQL introspection + field-level BOLA/BFLA differential", graphql_authz_mod),
    "flow_engine":  ("Stateful business-logic flows: skip/mutate/replay invariants", flow_engine_mod),
    "ssrf_proof":   ("SSRF proof: cloud metadata credential extraction (AWS/GCP/Azure)", ssrf_proof_mod),
    "jwt_audit":    ("JWT acceptance: alg=none, strip, expiry/claim tamper, kid/jku", jwt_audit_mod),
    "discovery":    ("Mutation fuzzing + differential anomaly (novel candidate finder)", discovery_mod),
    "oauth_flow":   ("OAuth redirect_uri/state/PKCE downgrade checks", oauth_flow_mod),
    "coverage_fuzz":("Coverage-guided mutation fuzzing (signature corpus)", coverage_fuzz_mod),
    "openapi_drive":("Schema-driven OpenAPI authz (path/query/body from spec)", openapi_drive_mod),
    "shadow_api":   ("Shadow/zombie API inventory: spec diff + legacy auth regression", shadow_mod),
    "ai":           ("LLM/RAG: model listing, reproducible prompt-leak anchor, sources", ai_mod),
    "database":     ("Exposed Redis/Mongo/ES/CouchDB/Memcached + SQL banners (read-only)", database_mod),
    "baas":         ("Firebase/Supabase anonymous data exposure (read-only, rules proof)", baas_mod),
    "mobile":       ("Static APK/IPA audit: manifest, exported components, secrets", mobile_mod),
    "xss":          ("Stored/blind XSS confirmed by an OOB callback", blind_xss_mod),
    "paths":        ("Wordlist API path discovery (read-only, soft-404 aware)", path_probe_mod),
    "csrf":         ("CSRF: missing form tokens + forged-origin state changes", csrf_mod),
    "waf":          ("WAF-aware payload retries with an application oracle", waf_mod),
    "captcha":      ("CAPTCHA enforcement audit (missing/empty/replay tokens)", captcha_mod),
    "cloud_id":     ("Read-only Entra/Graph identity inventory and over-permission", cloud_id_mod),
    "objects":      ("Object factory: create as owner, test read/write/delete as tester", objects_mod),
    "xss_context":  ("Context-aware XSS: classify reflection, context payloads, browser proof", xss_context_mod),
    "xss_multi":    ("Multi-reflection / HPP XSS with browser proof", xss_multi_mod),
    "dom_xss":      ("Runtime DOM XSS: query/hash sinks, innerHTML, browser proof", dom_xss_mod),
    "upload_xss":   ("Stored XSS via upload filename/SVG content with browser proof", upload_xss_mod),
    "csp":          ("Content-Security-Policy parser and weakness report", csp_mod),
    "cmd_injection":("OS/LaTeX command injection with canary output or timing", cmd_mod),
    "dep_confusion":("Dependency confusion: private package names missing publicly", dep_mod),
    "sqli":         ("SQLi proof via UNION metadata extraction (version/user/db)", sqli_extract_mod),
    "wordpress":    ("WordPress core/plugin surface: versions, REST, xmlrpc, files", wordpress_mod),
}


def run_one(name, mod, targets, kwargs, budget_seconds):
    """Run a module in a daemon thread with a wall-clock timeout.

    Using a daemon thread instead of ThreadPoolExecutor means that when
    a module exceeds its budget, the runaway thread does not block
    Python's exit. The module keeps running until the process exits,
    but the harness continues to the next module.

    This is what makes --module-timeout actually work: with the
    ThreadPoolExecutor + with-block version, a timeout fires but the
    'with' exit blocks on shutdown(wait=True), so the harness still
    hangs waiting for the stuck module.
    """
    import threading
    print(f"[DEBUG] run_one called: name={name} budget={budget_seconds}s", flush=True)
    t0 = time.time()
    holder = {"result": None, "error": None}

    def target_fn():
        try:
            holder["result"] = mod.run(targets, **kwargs)
        except Exception as e:
            holder["error"] = e

    t = threading.Thread(target=target_fn, daemon=True, name=f"mod-{name}")
    t.start()
    t.join(timeout=budget_seconds)
    elapsed = time.time() - t0
    if t.is_alive():
        # Preserve findings a module already confirmed before its budget ran
        # out; modules append to a module-global FINDINGS list as they go.
        partial = list(getattr(mod, "FINDINGS", []) or [])
        return (name, partial, elapsed, "timeout")
    if holder["error"] is not None:
        partial = list(getattr(mod, "FINDINGS", []) or [])
        return (name, partial, elapsed,
                f"{type(holder['error']).__name__}: {holder['error']}")
    return (name, holder["result"] or [], elapsed, None)


def run_with_timeout(callable_fn, budget_seconds):
    """Run a zero-arg callable in a daemon thread with a timeout.
    Returns (result_or_None, elapsed, error_or_None).
    Used by special-case dispatch blocks (recon, defi_poc) that don't
    match the generic (targets, **kwargs) call shape."""
    import threading
    t0 = time.time()
    holder = {"result": None, "error": None}

    def target_fn():
        try:
            holder["result"] = callable_fn()
        except Exception as e:
            holder["error"] = e

    t = threading.Thread(target=target_fn, daemon=True)
    t.start()
    t.join(timeout=budget_seconds)
    elapsed = time.time() - t0
    if t.is_alive():
        return (None, elapsed, "timeout")
    if holder["error"] is not None:
        return (None, elapsed, f"{type(holder['error']).__name__}: {holder['error']}")
    return (holder["result"] or [], elapsed, None)


def print_banner():
    print(BANNER)


def parse_targets(args) -> list:
    targets = []
    if args.target:
        t = args.target.strip()
        if not t.startswith("http"):
            t = f"https://{t}"
        targets.append(t)
    if args.file:
        with open(args.file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    if not line.startswith("http"):
                        line = f"https://{line}"
                    targets.append(line)
    return list(set(targets))


def load_endpoints(path):
    """Read one endpoint path/URL per line; '#' comments and blanks skipped."""
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line)
    return out


def normalize_domain(target: str) -> str:
    from urllib.parse import urlparse
    p = urlparse(target)
    return p.netloc or p.path


def run_module(name, mod, targets, args, all_findings):
    print(f"\n\033[1;36m{'─'*60}\033[0m")
    print(f"\033[1;36m[MODULE] {name.upper()}\033[0m")
    print(f"\033[0;37m{MODULES[name][0]}\033[0m")
    print(f"\033[1;36m{'─'*60}\033[0m")

    import inspect
    try:
        # ── Modules with bespoke execution shape ─────────────────
        if name == "recon":
            for target in targets:
                domain = normalize_domain(target)
                outdir = Path(args.output) / domain / "recon"
                _, elapsed, err = run_with_timeout(
                    lambda d=domain, o=outdir: mod.run(d, o),
                    budget_seconds=getattr(args, "module_timeout", 120))
                if err == "timeout":
                    print(f"\033[1;31m[MODULE TIMEOUT]\033[0m recon exceeded "
                          f"{getattr(args, 'module_timeout', 120)}s — partial results may be missing")
                    break
                elif err:
                    print(f"\033[1;31m[MODULE ERROR]\033[0m recon: {err}")
                else:
                    print(f"\033[0;37m[MODULE OK]\033[0m recon completed in {elapsed:.1f}s")
            return

        if name == "defi_poc":
            import os as _os
            _rpc = _os.environ.get("FORK_RPC")
            if _rpc and _os.environ.get("ALLOW_FOUNDRY") == "1":
                results, elapsed, err = run_with_timeout(
                    lambda: mod.run(targets=targets, rpc_url=_rpc),
                    budget_seconds=getattr(args, "module_timeout", 120))
                if err == "timeout":
                    print(f"\033[1;31m[MODULE TIMEOUT]\033[0m defi_poc exceeded "
                          f"{getattr(args, 'module_timeout', 120)}s")
                elif err:
                    print(f"\033[1;31m[MODULE ERROR]\033[0m defi_poc: {err}")
                else:
                    print(f"\033[0;37m[MODULE OK]\033[0m defi_poc completed in {elapsed:.1f}s")
                    all_findings.extend(results or [])
            else:
                print("[!] defi_poc needs FORK_RPC + ALLOW_FOUNDRY=1 — skipping")
            return

        # ── Everything else: pass only kwargs the module accepts ─
        candidate_kwargs = {
            "auth_token":   args.jwt,
            "jwt_token":    args.jwt,
            "wordlist_path": args.wordlist,
            "oob_domain":   args.oob,
            "oob":          getattr(args, "oob_handle", None),
            "own_id":       args.own_id,
            "deep":         args.deep,
            "known_email":  getattr(args, "email", None),
            "pre_2fa_token": None,
            "expired_token": None,
            "target_email":  None,
            "client_id":     None,
            "subdomains":    None,
            "subdomains_config": getattr(args, "subdomains_config", None),
            "ports":         getattr(args, "ports", None),
            "tls":           getattr(args, "tls", None),
            "vhost":         getattr(args, "vhost", None),
            "test_xxe_upload": False,
            "ssrf_param":    "url",
            "rpc_url":       __import__("os").environ.get("FORK_RPC"),
            "quick":         getattr(args, "creds_quick", False),
            "contract_addresses": [],
            "etherscan_api_key":  __import__("os").environ.get("ETHERSCAN_API_KEY"),
            "agent_payload": getattr(args, "agent_payload", None),
            "agent_profile": getattr(args, "agent_profile", None),
            "endpoints": getattr(args, "endpoints_list", None),
            "routes": (getattr(args, "routes_by_consumer", {}) or {}).get(
                {"injection": "injection", "authz": "authz",
                 "graphql_authz": "authz", "flow_engine": "flow",
                 "race_engine": "flow", "objects": "flow"}.get(name),
                getattr(args, "route_list", None)),
            "identities": getattr(args, "identities", None),
            "authz": getattr(args, "authz", None),
            "auto_authz": getattr(args, "auto_authz", False),
            "race": getattr(args, "race", None),
            "graphql": getattr(args, "graphql", None),
            "flow": getattr(args, "flow", None),
            "ssrf": getattr(args, "ssrf", None),
            "webhook": getattr(args, "webhook", None),
            "upload": getattr(args, "upload", None),
            "shadow": getattr(args, "shadow", None),
            "ai": getattr(args, "ai", None),
            "xss": getattr(args, "xss", None),
            "ws": getattr(args, "ws", None),
            "protocol": getattr(args, "protocol", None),
            "wordlist": getattr(args, "api_wordlist", None),
            "csrf": getattr(args, "csrf", None),
            "waf": getattr(args, "waf", None),
            "captcha": getattr(args, "captcha", None),
            "sqli": getattr(args, "sqli", None),
            "cloud_id": getattr(args, "cloud_id", None),
            "objects": getattr(args, "objects", None),
            "xss_context": getattr(args, "xss_context", None),
            "xss_multi": getattr(args, "xss_multi", None),
            "dom_xss": getattr(args, "dom_xss", None),
            "upload_xss": getattr(args, "upload_xss", None),
            "csp": getattr(args, "csp", None),
            "cmd_injection": getattr(args, "cmd_injection", None),
            "dep_confusion": getattr(args, "dep_confusion", None),
            "jwt_audit": getattr(args, "jwt_audit", None),
            "discovery": getattr(args, "discovery", None),
            "offchain": getattr(args, "offchain", None),
            "oauth": getattr(args, "oauth", None),
            "oidc": getattr(args, "oidc", None),
            "database": getattr(args, "database", None),
            "mobile": getattr(args, "mobile", None),
            "recon_api": getattr(args, "recon_api", None),
            "coverage": getattr(args, "coverage", None),
            "openapi": getattr(args, "openapi", None),
            "module_timeout": getattr(args, "module_timeout", 120),
            "allow_state_change": getattr(args, "_allow_state_change", False),
        }
        sig = inspect.signature(mod.run)
        accepted = set(sig.parameters.keys())
        kwargs = {k: v for k, v in candidate_kwargs.items() if k in accepted}
        name_, results_, elapsed_, err_ = run_one(
            name, mod, targets, kwargs,
            budget_seconds=getattr(args, "module_timeout", 120))
        if err_ == "timeout":
            print(f"\033[1;31m[MODULE TIMEOUT]\033[0m {name} exceeded "
                  f"{getattr(args, 'module_timeout', 120)}s — keeping "
                  f"{len(results_ or [])} confirmed finding(s)")
        elif err_:
            print(f"\033[1;31m[MODULE ERROR]\033[0m {name}: {err_}")
            if results_:
                print(f"[MODULE ERROR] keeping {len(results_)} confirmed "
                      "finding(s)")
        else:
            print(f"\033[0;37m[MODULE OK]\033[0m {name} completed in {elapsed_:.1f}s")
        all_findings.extend(results_ or [])

    except Exception as e:
        print(f"\033[1;31m[ERROR]\033[0m Module {name} failed: {e}")
        import traceback
        traceback.print_exc()


# Titles that assert "this thing exists". Those claims are the ones a catch-all
# router can fake, so they get one verification request before being reported.
CATCHALL_TITLE = re.compile(
    r"(exposed|accessible|found|accepted at|uploaded|reachable without|"
    r"actuator|config properties|beans|heapdump|mappings|sensitive file|"
    r"backup file|git |env file|api spec|abi exposed|imds accessible|"
    r"debug endpoint|phpinfo|admin panel|swagger|source map|metrics|"
    r"param accepted|endpoint responds|serialized data)", re.I)


# Modules whose findings are mostly "this path exists" claims. For these the
# soft-404 check is authoritative even when the title wording is unfamiliar.
EXISTENCE_MODULES = {
    "framework_misconfig", "infra", "credential_exposure", "defi",
    "business_logic", "protocol_attacks", "oauth_sso", "deserialization",
    "cloud_container", "api_advanced",
}


def filter_catchall(findings, targets, identities_path=None):
    """Drop existence claims that are just the site's catch-all page."""
    if not findings:
        return findings, 0

    base_headers = {"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"}
    if identities_path:
        try:
            ident = json.load(open(identities_path))["identities"]
            owner = ident.get("owner") or ident.get("admin") or next(iter(ident.values()))
            base_headers.update(owner.get("headers") or {})
        except Exception:
            pass

    sessions = {}
    for target in targets:
        url = target if "://" in target else "https://" + target
        origin = soft404.origin_of(url)
        session = requests.Session()
        session.headers.update(base_headers)
        sessions[origin] = session

    kept, dropped = [], 0
    resp_cache = {}
    deadline = time.time() + 120
    for idx, f in enumerate(findings):
        url = str(f.get("url") or "")
        module = str(f.get("module") or "")
        if not url.startswith("http") or not (
                module in EXISTENCE_MODULES
                or CATCHALL_TITLE.search(str(f.get("title") or ""))):
            kept.append(f)
            continue
        if time.time() > deadline:
            kept.extend(findings[idx:])
            break
        origin = soft404.origin_of(url)
        session = sessions.get(origin)
        if session is None:
            session = requests.Session()
            session.headers.update(base_headers)
            sessions[origin] = session
        ctrl = soft404.control(session, origin)
        cache_key = (origin, url.split("?")[0])
        if cache_key in resp_cache:
            resp = resp_cache[cache_key]
        else:
            try:
                resp = session.get(url, timeout=10, allow_redirects=True, verify=False)
            except Exception:
                resp = None
            resp_cache[cache_key] = resp
        if resp is not None and soft404.is_soft_404(resp, ctrl):
            dropped += 1
            continue
        if module in EXISTENCE_MODULES and resp is not None and \
                resp.status_code >= 500 and soft404.looks_like_html(resp):
            dropped += 1
            continue
        kept.append(f)

    if dropped:
        print(f"\n\033[1;33m[FILTER]\033[0m suppressed {dropped} catch-all "
              f"existence claim(s) (SPA/soft-404)")
    return kept, dropped


def verify_run_integrity(audit_path, mission_obj, mission_hash_start,
                         scope_path, scope_hash_start):
    """Verify audit chain and mission/scope integrity before reporting.

    Returns (ok, errors, audit_info). The audit chain is checked after the
    run_end event is written, so a missing or tampered log blocks the report.
    """
    errors = []
    info = None
    if audit_path:
        ok, reason, count = audit.verify(audit_path)
        if not ok:
            errors.append(f"audit chain failed: {reason}")
        try:
            summary = audit.summary(audit_path)
        except Exception as exc:  # noqa: BLE001
            summary = {"error": str(exc)}
        info = {
            "path": str(audit_path),
            "chain_ok": ok,
            "chain_reason": reason,
            "events": count,
            "summary": summary,
            "mission_hash": mission_hash_start,
            "scope_hash": scope_hash_start,
        }
    if mission_obj is not None and mission_hash_start:
        current = mission_obj.hash()
        if current != mission_hash_start:
            errors.append("mission file changed during the run")
        if info is not None:
            info["mission_hash_end"] = current
    if scope_path and scope_hash_start:
        try:
            current = hashlib.sha256(Path(scope_path).read_bytes()).hexdigest()
        except OSError:
            current = None
        if current != scope_hash_start:
            errors.append("scope file changed during the run")
        if info is not None:
            info["scope_hash_end"] = current
    return (not errors), errors, info


def generate_report(findings, output_dir, targets, scope=None,
                    selected_modules=None, graph_input=None, coverage=None,
                    audit_info=None, exposure=None, cve=None, corpus=None):
    """Generate markdown + JSON report."""
    methodology.annotate_findings(findings)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_dir = Path(output_dir) / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)

    json_path = report_dir / f"findings_{ts}.json"
    md_path = report_dir / f"report_{ts}.md"
    external = attack_graph.load_external(graph_input) if graph_input else None
    graph = attack_graph.analyze(findings, external)
    paths = graph["paths"]
    graph_path = report_dir / f"attack_paths_{ts}.json"
    graph_path.write_text(json.dumps(graph, indent=2))
    model = threat_model.build(scope, targets, selected_modules, findings,
                               coverage=coverage)
    threat_path = report_dir / f"threat_model_{ts}.json"
    threat_path.write_text(json.dumps(model, indent=2))

    # JSON
    json_path.write_text(json.dumps(findings, indent=2))

    # Severity grouping
    by_sev = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    for f in findings:
        sev = f.get("severity", "INFO")
        by_sev.setdefault(sev, []).append(f)

    # Markdown report
    lines = [
        f"# Red Team Pentest Report",
        f"",
        f"**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"**Targets:** {', '.join(targets)}",
        f"**Total Findings:** {len(findings)}",
        f"",
    ]
    if scope is not None:
        scoped = not getattr(scope, "unscoped", False)
        lines += [
            "## Engagement",
            "",
            f"**Engagement:** {scope.engagement or '(unnamed)'}",
            f"**Mode:** {'scoped' if scoped else 'unscoped (open — no host allowlist)'}",
            f"**In scope:** {', '.join(scope.in_scope) if scoped else '(open — no host allowlist)'}",
            f"**Excluded:** {', '.join(scope.exclude) or '(none)'}",
            f"**Window:** {scope.window or '(unbounded)'}",
            "",
        ]
        assessment = getattr(scope, "assessment", {}) or {}
        if assessment:
            lines += [
                "## Assessment",
                "",
                f"**Type:** {assessment.get('type', 'security assessment')}",
                f"**Client:** {assessment.get('client', '(internal)')}",
                f"**Assessor:** {assessment.get('assessor', '(unspecified)')}",
                f"**Authorization:** {assessment.get('authorization', '(recorded in scope file)')}",
                f"**Classification:** {assessment.get('classification', 'Confidential')}",
                f"**Methodology:** {', '.join(assessment.get('methodology') or []) or '(unspecified)'}",
                "",
            ]
    if audit_info is not None:
        summary = audit_info.get("summary") or {}
        runs = summary.get("runs") or []
        lines += [
            "## Audit",
            "",
            f"**Audit log:** `{audit_info.get('path', '')}`",
            f"**Chain:** {'PASS' if audit_info.get('chain_ok') else 'FAIL'} "
            f"({audit_info.get('chain_reason', '')})",
            f"**Events:** {audit_info.get('events', 0)}",
            f"**Run(s):** {', '.join(runs) if runs else '(none)'}",
            f"**Mission hash:** `{str(audit_info.get('mission_hash') or '-')[:16]}...`",
            f"**Scope hash:** `{str(audit_info.get('scope_hash') or '-')[:16]}...`",
            "",
        ]
    lines += ["", threat_model.render_section(model), ""]
    if coverage is not None:
        lines += [coverage.render_outcome_section(), ""]
        lines += [coverage_mod.Coverage.render_corpus_section(corpus), ""]
    lines += [
        "## Summary",
        f"",
        f"| Severity | Count |",
        f"|----------|-------|",
    ]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = len(by_sev.get(sev, []))
        if count:
            lines.append(f"| {sev} | {count} |")

    lines += ["", methodology.render_report_section(findings, selected_modules),
              "", attack_graph.render_report_section(paths),
              "", attack_graph.render_phase_section(graph, selected_modules),
              "", rce_paths.render_report_section(findings),
              "", exposure_mod.render_report_section(exposure),
              "", cve_mod.render_report_section(cve),
              "", ledger.render_report_section(), "---", ""]

    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        sev_findings = by_sev.get(sev, [])
        if not sev_findings:
            continue
        lines.append(f"## {sev} Findings ({len(sev_findings)})")
        lines.append("")
        for i, f in enumerate(sev_findings, 1):
            lines += [
                f"### {i}. {f.get('title', 'Unknown')}",
                f"",
                f"- **ID:** `{f.get('id', '')}` (fingerprint `{f.get('fingerprint', '')}`)",
                f"- **Module:** `{f.get('module', '')}`",
                f"- **Confidence:** **{f.get('confidence', 'candidate')}**",
                f"- **Provenance:** `{f.get('provenance', 'none')}` — "
                f"{provenance_mod.label(f)}",
                f"- **URL:** `{f.get('url', '')}`",
                f"- **CWE:** {f.get('cwe', 'n/a')}",
                f"- **WSTG:** {', '.join(f.get('wstg') or []) or 'n/a'}",
                f"- **Detail:** {f.get('detail', '')}",
            ]
            attacks = f.get("attack") or []
            if attacks:
                lines.append("- **ATT&CK:** " + ", ".join(
                    f"{a.get('id')} {a.get('name')} ({a.get('tactic')})"
                    for a in attacks))
            if f.get("api_top10"):
                lines.append("- **OWASP API Top 10:** "
                             + ", ".join(f["api_top10"]))
            request = f.get("request") or {}
            if request.get("url"):
                ident = request.get("identity")
                lines.append(
                    f"- **Request:** `{request.get('method', 'GET')} "
                    f"{request.get('url')}`" + (f" as `{ident}`" if ident else ""))
            response = f.get("response") or {}
            if response.get("status") is not None:
                lines.append(f"- **Response:** HTTP {response.get('status')}")
            if f.get("evidence"):
                lines += [
                    f"",
                    f"**Evidence:**",
                    f"```",
                    f"{f.get('evidence', '')[:500]}",
                    f"```",
                ]
            if f.get("payload") or f.get("payload_origin"):
                payload = f.get("payload") or f.get("payload_origin", "")
                lines += [f"- **Payload:** `{payload[:200]}`"]
            lines.append("")

    lines += [
        "---",
        "",
        "*Generated by RedTeam Harness — for authorized pentesting only.*",
    ]

    md_path.write_text("\n".join(lines))

    print(f"\n\033[1;32m[REPORT]\033[0m")
    print(f"  JSON: {json_path}")
    print(f"  MD:   {md_path}")
    print(f"  PATHS: {graph_path} ({len(paths)})")
    print(f"  THREAT: {threat_path}")
    return md_path, json_path


def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="Red Team Harness — Web / API / DeFi Pentesting"
    )

    # Target
    target_grp = parser.add_argument_group("Target")
    target_grp.add_argument("-t", "--target", help="Single target domain or URL")
    target_grp.add_argument("-f", "--file", help="File with list of targets (one per line)")
    target_grp.add_argument("--target-manifest",
                            help="targets.yaml with multiple URLs, auth modes, "
                                 "and named role identities")
    target_grp.add_argument("--exposure-context",
                            help="JSON with internet_exposure (0-1), "
                                 "business_criticality (0-1), credentials")
    target_grp.add_argument("--technologies",
                            help="JSON list of {name, version?} for CVE correlation")
    target_grp.add_argument("--kev-feed",
                            help="local CISA KEV JSON snapshot; no remote fetch")
    target_grp.add_argument("--epss-feed",
                            help="optional local FIRST EPSS JSON snapshot")

    # Modules
    mod_grp = parser.add_argument_group("Modules")
    mod_grp.add_argument("--modules", default="all",
                         help="Comma-separated modules: recon,auth,ssrf,idor,cors,defi (default: all; 'auto' uses --hint)")
    mod_grp.add_argument("--hint",
                         help="Task hint for deterministic module routing "
                              "(used by --plan and --modules auto)")
    mod_grp.add_argument("--plan", action="store_true",
                         help="print the modules a --hint routes to and exit")
    mod_grp.add_argument("--playbook",
                         help="YAML playbook that sets module order (e.g. playbooks/web-api.yaml)")
    mod_grp.add_argument("--graph-input",
                         help="External attack graph JSON (e.g. from bloodhound_ingest.py)")
    mod_grp.add_argument("--profile", choices=["all", "stable"], default="all",
                         help="stable = modules with a dedicated suite and lab track record")
    mod_grp.add_argument("--full", action="store_true",
                         help="Run all modules including deep scans")
    mod_grp.add_argument("--defi", action="store_true",
                         help="Enable DeFi/Web3 specific modules")
    mod_grp.add_argument("--module-timeout", type=int, default=300,
                         help="Per-module wall-clock timeout in seconds (default 120)")
    mod_grp.add_argument("--creds-quick", action="store_true",
                         help="Quick creds scan: 12 requests, not 600")
    mod_grp.add_argument("--deep", action="store_true",
                         help="Deep mode: crawl all discovered endpoints")
    mod_grp.add_argument("--agent-payload",
                         help="JSON file of pre-signed agent actions for the "
                              "agent_binding module (owned addresses only)")
    mod_grp.add_argument("--agent-profile",
                         help="Protocol profile name (profiles/<name>.json) or "
                              "path; overrides signer.profile in --agent-payload")
    mod_grp.add_argument("--endpoints",
                         help="File of extra endpoint paths/URLs (one per line) "
                              "for modules that accept seeding (cors)")
    mod_grp.add_argument("--routes",
                         help="routes.json from discover_http.py; drives the "
                              "discovered-but-untested corpus section and is "
                              "fed to injection/authz")
    mod_grp.add_argument("--auto-routes", action="store_true",
                         help="statically harvest JS/OpenAPI routes before "
                              "module dispatch and feed them to injection")
    mod_grp.add_argument("--runtime", action="store_true",
                         help="load the SPA in headless Chrome and capture "
                              "XHR/fetch/WebSocket routes")
    mod_grp.add_argument("--runtime-storage",
                         help="Playwright storage_state.json for an "
                              "authenticated browser session")
    mod_grp.add_argument("--runtime-pages",
                         help="comma-separated SPA routes to visit")
    mod_grp.add_argument("--runtime-config",
                         help="api-recon style JSON config for credential-free "
                              "browser stubs/mocks and response neutralisation")
    mod_grp.add_argument("--har", help="HAR file to import into the observation "
                                       "store and route graph")
    mod_grp.add_argument("--transactions",
                         help="SQLite transaction store "
                              "(default: <output>/transactions.db)")
    mod_grp.add_argument("--trace", action="store_true",
                         help="print one line per HTTP hop (method, path, "
                              "query parameter names, status)")
    mod_grp.add_argument("--provision",
                         help="provision.json; create owner/tester accounts "
                              "and write <output>/identities.json")
    mod_grp.add_argument("--identities",
                         help="JSON identities for the authz module "
                              "(owner/tester/admin headers)")
    mod_grp.add_argument("--authz",
                         help="JSON authz request specs "
                              "(owner_only / admin_only / authenticated)")
    mod_grp.add_argument("--auto-authz", action="store_true",
                         help="replay discovered object routes as "
                              "owner/tester/anonymous (needs --identities)")
    mod_grp.add_argument("--race",
                         help="JSON race config (allow_state_change, concurrency, requests)")
    mod_grp.add_argument("--graphql",
                         help="JSON GraphQL authz config (endpoint, queries)")
    mod_grp.add_argument("--flow",
                         help="JSON stateful flow config (steps, skip, mutations)")
    mod_grp.add_argument("--ssrf",
                         help="JSON SSRF proof config (requests, param, metadata_base)")
    mod_grp.add_argument("--webhook",
                         help="JSON webhook-SSRF config (confirm, allow_state_change, "
                              "requests with path/field/body)")
    mod_grp.add_argument("--upload",
                         help="JSON upload config (confirm, allow_state_change, endpoints)")
    mod_grp.add_argument("--shadow",
                         help="JSON shadow-API config (confirm, specs, routes, versions)")
    mod_grp.add_argument("--ai",
                         help="JSON LLM/RAG config (confirm, allow_prompt, chat, rag)")
    mod_grp.add_argument("--xss",
                         help="JSON stored/blind XSS config (confirm, allow_state_change, endpoints)")
    mod_grp.add_argument("--ws",
                         help="JSON WebSocket config (endpoints, owner/tester "
                              "headers, messages, allow_state_change, allow_ssrf)")
    mod_grp.add_argument("--protocol",
                         help="JSON protocol config (allow_write, allow_email, "
                              "grpc_ports); writes and email are opt-in")
    mod_grp.add_argument("--noise",
                         help="noise profile JSON; suppress known false positives")
    mod_grp.add_argument("--jwt-audit",
                         help="JSON JWT audit config (endpoint, token)")
    mod_grp.add_argument("--discovery",
                         help="JSON mutation-fuzz config (requests, max_mutations)")
    mod_grp.add_argument("--offchain",
                         help="JSON off-chain auth config (signed digest binding, "
                              "control endpoints, RPC key exposure, REST/WS parity)")
    mod_grp.add_argument("--oauth",
                         help="JSON OAuth flow config (client_id, redirect_uri)")
    mod_grp.add_argument("--oidc",
                         help="JSON OIDC config (realm, client_id, redirect_uri); "
                              "optional, realm/client are auto-discovered")
    mod_grp.add_argument("--database",
                         help="JSON datastore config (hosts, ports, timeout); "
                              "read-only, metadata-only checks")
    mod_grp.add_argument("--mobile",
                         help="JSON mobile config (paths, max_file_mb, "
                              "max_total_mb); offline APK/IPA audit")
    mod_grp.add_argument("--recon-api",
                         help="JSON passive recon config (sources, output_dir, "
                              "max_subdomains)")
    mod_grp.add_argument("--subdomains", dest="subdomains_config",
                         help="JSON active subdomain config (domains, wordlist, "
                              "threads, output_dir)")
    mod_grp.add_argument("--ports",
                         help="JSON active port-scan config (hosts, ports, "
                              "banner, output_dir)")
    mod_grp.add_argument("--tls",
                         help="JSON TLS inventory config (hosts, ports, "
                              "server_hostname, output_dir)")
    mod_grp.add_argument("--vhost",
                         help="JSON virtual-host config (url, hostnames, domain, "
                              "wordlist, output_dir)")
    mod_grp.add_argument("--coverage",
                         help="JSON coverage-fuzz config (seed, iterations)")
    mod_grp.add_argument("--outcomes",
                         help="JSON coverage outcomes (surface, risk_area, outcome, evidence)")
    mod_grp.add_argument("--openapi",
                         help="JSON OpenAPI-drive config (spec, path_params)")

    # Auth
    auth_grp = parser.add_argument_group("Auth")
    auth_grp.add_argument("--jwt", help="JWT token to use for authenticated tests")
    auth_grp.add_argument("--cookie", help="Cookie string (name=value)")
    auth_grp.add_argument("--header", help="Custom header (Name:Value)")
    auth_grp.add_argument("--wordlist", help="Wordlist for JWT bruteforce")
    auth_grp.add_argument("--api-wordlist",
                          help="Wordlist for --modules paths (default wordlists/api.txt)")
    auth_grp.add_argument("--csrf",
                          help="JSON CSRF active config (confirm, allow_state_change, endpoints)")
    auth_grp.add_argument("--waf",
                          help="JSON WAF-evolution config (confirm, allow_waf_evasion, oracle)")
    auth_grp.add_argument("--captcha",
                          help="JSON CAPTCHA audit config (confirm, allow_state_change, token_field)")
    auth_grp.add_argument("--sqli",
                          help="JSON SQLi extraction config (endpoint, param, quote, comment)")
    auth_grp.add_argument("--cloud-id",
                          help="JSON Entra/Graph read-only identity inventory config")
    auth_grp.add_argument("--objects",
                          help="JSON object-factory config (create/read/update/delete)")
    auth_grp.add_argument("--xss-context",
                          help="JSON context-aware XSS config (endpoints, browser proof)")
    auth_grp.add_argument("--xss-multi",
                          help="JSON multi-reflection/HPP XSS config")
    auth_grp.add_argument("--dom-xss",
                          help="JSON runtime DOM XSS config (query/hash sinks)")
    auth_grp.add_argument("--upload-xss",
                          help="JSON stored XSS upload config (filename/SVG)")
    auth_grp.add_argument("--csp",
                          help="JSON CSP audit config (optional paths/headers)")
    auth_grp.add_argument("--cmd-injection",
                          help="JSON command-injection config (endpoints, canaries)")
    auth_grp.add_argument("--dep-confusion",
                          help="JSON dependency-confusion config (manifests, registries)")

    # IDOR
    idor_grp = parser.add_argument_group("IDOR")
    idor_grp.add_argument("--own-id", type=int, default=1,
                          help="Your known user/object ID for IDOR baseline (default: 1)")

    # SSRF
    ssrf_grp = parser.add_argument_group("SSRF")
    ssrf_grp.add_argument("--oob", help="OOB domain for blind SSRF (e.g. interactsh/Burp Collaborator)")
    ssrf_grp.add_argument("--oob-auto", action="store_true",
                          help="start interactsh-client and confirm callbacks automatically")
    ssrf_grp.add_argument("--oob-server", default="oast.pro",
                          help="interactsh server for --oob-auto")
    ssrf_grp.add_argument("--oob-local", action="store_true",
                          help="start a local HTTP callback listener (no "
                               "external service) for blind XXE/SSRF labs")
    ssrf_grp.add_argument("--oob-local-bind", default="0.0.0.0",
                          help="bind address for --oob-local (default: 0.0.0.0)")
    ssrf_grp.add_argument("--oob-local-port", type=int, default=0,
                          help="bind port for --oob-local (default: random)")
    ssrf_grp.add_argument("--oob-local-url",
                          help="advertised base URL for --oob-local when the "
                               "target reaches the listener via another host "
                               "(e.g. http://host.docker.internal:8888)")

    # Output
    out_grp = parser.add_argument_group("Output")
    out_grp.add_argument("-o", "--output", default="./output",
                         help="Output directory (default: ./output)")
    out_grp.add_argument("--dump-requests", metavar="FILE",
                         help="write captured HTTP exchanges as a redacted HAR "
                              "file for reproduction")

    # Safety
    safety_grp = parser.add_argument_group("Safety")
    safety_grp.add_argument("--scope",
                            help="Engagement scope file (YAML/JSON); every "
                                 "request host must match in_scope and not exclude "
                                 "(use scope mode: open for an open assessment)")
    safety_grp.add_argument("--unscoped", "--no-scope", dest="unscoped",
                            action="store_true",
                            help="Explicit open assessment with no in_scope host "
                                 "allowlist (rate limit, excludes, stop file, "
                                 "budget, audit and risk gates still apply)")
    safety_grp.add_argument("--require-lock", action="store_true",
                            help="Refuse to run unless the scope file matches "
                                 "its SHA-256 lock (<scope>.lock)")
    safety_grp.add_argument("--scope-lock",
                            help="Lock file path for --require-lock "
                                 "(default: <scope>.lock)")
    safety_grp.add_argument("--max-rps", type=float, default=0,
                            help="Global request rate cap in requests/sec "
                                 "(0 = unlimited)")
    safety_grp.add_argument("--mission",
                            help="mission YAML/JSON with ROE, risk approvals, "
                                 "stop file, and budget; implies its scope")
    safety_grp.add_argument("--audit",
                            help="append-only action audit JSONL path "
                                 "(default: <output>/audit.jsonl with --mission)")
    safety_grp.add_argument("--allow-risk", default="",
                            help="comma-separated risk classes to approve from the "
                                 "CLI (audited; mission approvals still apply)")
    safety_grp.add_argument("--tools",
                            help="tool registry YAML (default: tools.yaml if present)")
    safety_grp.add_argument("--no-redact", action="store_true",
                            help="do not mask tokens/cookies in report evidence")

    args = parser.parse_args()

    if args.plan:
        if not args.hint:
            print("[PLAN] --plan needs --hint \"<task description>\"")
            return 2
        text, matches = planner_mod.format_plan(args.hint)
        print(text)
        return 0 if matches else 2

    if args.scope and args.unscoped:
        print("[SCOPE] use either --scope FILE or --unscoped, not both "
              "(a scope file can set mode: open)")
        sys.exit(2)

    target_manifest = None
    if args.target_manifest:
        try:
            target_manifest = targets_mod.Manifest.load(args.target_manifest)
        except Exception as exc:  # noqa: BLE001
            print(f"[TARGETS] {exc}")
            sys.exit(2)
        errors, warnings = target_manifest.validate()
        if errors:
            print("[TARGETS] manifest validation failed:")
            for error in errors:
                print(f"  - {error}")
            sys.exit(2)
        for warning in warnings:
            print(f"[TARGETS] warning: {warning}")
        if target_manifest.scope_path:
            if args.unscoped:
                print("[TARGETS] --unscoped conflicts with manifest scope; use "
                      "mode: open in the scope file or remove the manifest scope")
                sys.exit(2)
            if args.scope and Path(args.scope).resolve() != \
                    target_manifest.scope_path.resolve():
                print("[TARGETS] --scope does not match manifest scope")
                sys.exit(2)
            if not args.scope:
                args.scope = str(target_manifest.scope_path)
        print(f"[TARGETS] {len(target_manifest.targets)} target(s) from "
              f"{target_manifest.path}")

    mission_obj = None
    if args.mission:
        try:
            mission_obj = mission_mod.Mission.load(args.mission)
        except Exception as exc:  # noqa: BLE001
            print(f"[MISSION] {exc}")
            sys.exit(2)
        ok, reasons = mission_obj.preflight()
        if not ok:
            print("[MISSION] preflight failed:")
            for reason in reasons:
                print(f"  - {reason}")
            sys.exit(2)
        if mission_obj.scope_path:
            if args.scope and \
                    Path(args.scope).resolve() != mission_obj.scope_path.resolve():
                print("[MISSION] --scope does not match mission.scope; use one "
                      "authoritative scope file")
                sys.exit(2)
            if args.unscoped and not mission_obj.scope.unscoped:
                print("[MISSION] --unscoped conflicts with scoped mission.scope")
                sys.exit(2)
            if not args.scope:
                args.scope = str(mission_obj.scope_path)
        else:
            if args.scope:
                print("[MISSION] mission defines an open scope without a scope "
                      "file; omit --scope")
                sys.exit(2)
        print(f"[MISSION] {mission_obj.engagement or '(unnamed)'} "
              f"risk={sorted(mission_obj.allowed_risk)} "
              f"stop={mission_obj.stop_file}")

    if args.require_lock and not args.scope:
        print("[SCOPE] --require-lock needs a scope file (--scope or mission.scope)")
        sys.exit(2)

    if not args.target and not args.file and target_manifest is None:
        parser.print_help()
        sys.exit(1)

    targets = parse_targets(args)
    if target_manifest is not None:
        targets = list(dict.fromkeys(target_manifest.urls() + targets))
    if not targets:
        print("[!] No valid targets found")
        sys.exit(1)

    args.endpoints_list = load_endpoints(args.endpoints) if args.endpoints else []
    if args.endpoints_list:
        print(f"[*] Seeded endpoints: {len(args.endpoints_list)}")

    discovered_routes = []
    route_objects = []
    if getattr(args, "routes", None):
        try:
            route_data = json.load(open(args.routes))
            base = route_data.get("target") or (targets[0] if targets else "")
            if isinstance(route_data, list):
                rows = route_data
            else:
                rows = (route_data.get("routes")
                        or route_data.get("endpoints") or [])
            for row in rows:
                if isinstance(row, str):
                    method, path = "GET", row
                    params = []
                else:
                    method = row.get("method") or "GET"
                    path = row.get("path") or row.get("url")
                    params = row.get("params") or []
                if not path:
                    continue
                url = (str(path) if str(path).startswith(("http://", "https://"))
                       else urljoin(base, str(path)))
                discovered_routes.append(f"{method.upper()} {url}")
                route_objects.append({"method": method.upper(), "path": url,
                                      "params": params, "source": "routes"})
            print(f"[ROUTES] {len(discovered_routes)} discovered endpoint(s)")
        except (OSError, ValueError) as exc:
            print(f"[ROUTES] cannot read {args.routes}: {exc}")
    for endpoint in args.endpoints_list:
        url = (endpoint if endpoint.startswith(("http://", "https://"))
               else urljoin(targets[0] if targets else "", endpoint))
        discovered_routes.append(f"GET {url}")
        route_objects.append({"method": "GET", "path": url,
                              "params": [], "source": "endpoints"})
    args.route_list = route_objects

    # ── Optional OOB listener ───────────────────────────────────
    if args.oob_auto and args.oob_local:
        print("[OOB] choose one of --oob-auto or --oob-local")
        sys.exit(2)
    if args.oob_local:
        try:
            args.oob_handle = oob_mod.LocalOOB(
                bind=args.oob_local_bind, port=args.oob_local_port,
                advertise=args.oob_local_url)
            args.oob = args.oob_handle.start()
            print(f"[OOB] local listener: {args.oob}")
        except Exception as e:  # noqa: BLE001
            print(f"[OOB] unavailable: {type(e).__name__}: {e}")
            args.oob_handle = None
    if args.oob_auto:
        try:
            args.oob_handle = oob_mod.OOB(server=args.oob_server)
            args.oob = args.oob_handle.start()
            print(f"[OOB] interactsh payload: {args.oob}")
        except Exception as e:  # noqa: BLE001
            print(f"[OOB] unavailable: {type(e).__name__}: {e}")
            args.oob_handle = None

    # ── Engagement scope + rate limit + coverage ledger ─────────
    sc = None
    limiter = None
    scope_path = args.scope
    if mission_obj is not None:
        sc = mission_obj.scope
        scope_path = (str(mission_obj.scope_path)
                      if mission_obj.scope_path else None)
    elif args.scope:
        try:
            sc = scope_mod.Scope.load(args.scope)
        except Exception as e:  # noqa: BLE001
            print(f"[SCOPE] cannot load {args.scope}: {e}")
            sys.exit(2)
    elif args.unscoped:
        sc = scope_mod.Scope.open(engagement="unscoped")
    else:
        print("[SCOPE] refusing to run without a scope file")
        print("[SCOPE] pass --scope FILE, or --unscoped for an explicitly "
              "authorized open assessment with no host allowlist")
        sys.exit(2)

    if getattr(args, "require_lock", False):
        ok, reason = scope_mod.verify_lock(scope_path, args.scope_lock)
        if not ok:
            print(f"[SCOPE] {reason}")
            sys.exit(2)
        print(f"[SCOPE] {reason}")
    bad = [t for t in targets if not sc.permits_url(t)]
    if bad:
        print(f"[SCOPE] refusing out-of-scope targets: {bad}")
        sys.exit(2)
    if not sc.in_window():
        print(f"[SCOPE] outside engagement window: {sc.window}")
        sys.exit(2)
    rps = args.max_rps or sc.max_rps or 0
    limiter = scope_mod.RateLimiter(rps) if rps else None
    print(f"[SCOPE] {sc.summary()}")
    if sc.unscoped:
        print("[SCOPE] open mode: no in_scope host allowlist; excludes, window, "
              "rate limit, stop file, budget, audit and risk gates still apply")
    if sc.max_rps and not args.max_rps:
        source = scope_path or "scope"
        print(f"[RATE] scope cap {sc.max_rps:g} rps (from {source})")

    scoped_headers = []
    if target_manifest is not None:
        sc.headers.update(target_manifest.default_headers())
        scoped_headers = target_manifest.scoped_headers()
        if len(target_manifest.targets) == 1:
            target = target_manifest.targets[0]
            if not args.jwt:
                manifest_token = target.auth_token()
                if manifest_token:
                    args.jwt = manifest_token
        elif scoped_headers:
            print("[TARGETS] origin-bound headers installed for "
                  f"{len(scoped_headers)} target origin(s)")
        identities = target_manifest.identities().get("identities") or {}
        if identities and not args.identities:
            identities_path = Path(args.output) / "identities.json"
            target_manifest.write_identities(identities_path)
            args.identities = str(identities_path)
            print(f"[TARGETS] wrote role identities: {identities_path}")

    mission_hash_start = mission_obj.hash() if mission_obj is not None else None
    scope_hash_start = None
    if scope_path:
        try:
            scope_hash_start = hashlib.sha256(
                Path(scope_path).read_bytes()).hexdigest()
        except OSError:
            scope_hash_start = None

    ledger.configure(str(Path(args.output) / "test_objects.json"))

    cov = coverage_mod.Coverage(
        path=str(Path(args.output) / "coverage.json"),
        engagement=getattr(sc, "engagement", "") if sc else "")

    audit_path = args.audit or (str(Path(args.output) / "audit.jsonl")
                                if mission_obj is not None else None)
    if audit_path:
        try:
            audit.configure(audit_path)
        except Exception as exc:  # noqa: BLE001
            print(f"[AUDIT] cannot open {audit_path}: {exc}")
            sys.exit(2)
        audit.record(
            action="run_start", tool="harness", target=",".join(targets),
            risk="read", scope_decision="allowed", status="started",
            metadata={
                "mission": str(mission_obj.path) if mission_obj else None,
                "mission_hash": mission_hash_start,
                "scope": sc.summary() if sc else None,
                "scope_mode": "unscoped" if sc.unscoped else "scoped",
                "scope_path": scope_path,
                "scope_hash": scope_hash_start,
                "audit_path": str(audit_path),
            })
        print(f"[AUDIT] {audit_path}")
        scope_mod.set_event_sink(lambda event: audit.record(**event))

    if mission_obj is not None:
        mission_obj.start()
        scope_mod.set_stop_checker(mission_obj.check_stop)
        scope_mod.set_request_hook(mission_obj.on_request)

    # CLI auth headers were parsed but never applied; route them through the
    # scope guard so every module session inherits them.
    cli_headers = {}
    if getattr(args, "cookie", None):
        cli_headers["Cookie"] = args.cookie
    if getattr(args, "header", None):
        hname, sep, hvalue = args.header.partition(":")
        if sep and hname.strip():
            cli_headers[hname.strip()] = hvalue.strip()
    sc.headers.update(cli_headers)

    scope_mod.install_guard(sc, limiter, coverage=cov,
                            headers=sc.headers,
                            scoped_headers=scoped_headers)

    if getattr(args, "provision", None) and not getattr(args, "identities", None):
        try:
            import provision as provision_mod
            with open(args.provision) as fh:
                cfg = json.load(fh)
            os.makedirs(args.output, exist_ok=True)
            out = provision_mod.provision(cfg, sc)
            path = os.path.join(args.output, "identities.json")
            with open(path, "w") as fh:
                json.dump(out, fh, indent=2)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            args.identities = path
            print(f"[PROVISION] wrote {path} "
                  f"({len(out.get('identities') or {})} identities)",
                  flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[PROVISION] failed: {exc}", flush=True)

    store = None
    try:
        seen_routes = {(str(r.get("method") or "GET").upper(), r.get("path"))
                       for r in route_objects}

        def _add_route(row, base):
            method = str(row.get("method") or "GET").upper()
            path = row.get("path") or row.get("url") or ""
            if not path:
                return
            url = (path if str(path).startswith(("http://", "https://"))
                   else urljoin(base, str(path)))
            key = (method, url)
            if key in seen_routes:
                return
            seen_routes.add(key)
            route_objects.append({**row, "method": method, "path": url})

        want_store = any([getattr(args, "har", None),
                          getattr(args, "runtime", False),
                          getattr(args, "auto_routes", False),
                          getattr(args, "transactions", None)])
        if want_store:
            import transactions as tx_mod
            store_path = (getattr(args, "transactions", None)
                          or os.path.join(args.output, "transactions.db"))
            store = tx_mod.Store(store_path)
            if route_objects:
                store.add_routes(route_objects)
            print(f"[STORE] {store_path}")

        if getattr(args, "har", None):
            from har_ingest import ingest as _ingest_har
            for t in targets:
                eps, found = _ingest_har(args.har, store=store, scope=sc,
                                         target=t)
                for row in found:
                    _add_route(row, t)
                for ep in eps:
                    _add_route({"method": "GET", "path": ep,
                                "params": [], "source": "har"}, t)
            print(f"[HAR] imported {args.har}")

        if getattr(args, "auto_routes", False) and not route_objects:
            from discover_http import discover as _discover_routes
            for t in targets:
                eps, _gql, found = _discover_routes(
                    t, headers=(sc.headers if sc is not None else cli_headers),
                    scope=sc)
                for row in found:
                    _add_route(row, t)
                for ep in eps:
                    _add_route({"method": "GET", "path": ep, "params": [],
                                "source": "discover"}, t)
            print(f"[ROUTES] auto-discovered {len(route_objects)} endpoint(s)")

        if getattr(args, "runtime", False):
            from runtime_harvest import harvest as _harvest_runtime
            pages = [p.strip() for p in (getattr(args, "runtime_pages", None)
                                        or "").split(",") if p.strip()]
            owner_cookies = None
            if getattr(args, "identities", None):
                import identity as id_mod
                owner = id_mod.identities(args.identities).get("owner")
                if owner:
                    owner_cookies = owner.get("cookies")
            for t in targets:
                found = _harvest_runtime(
                    t, scope=sc,
                    storage_state=getattr(args, "runtime_storage", None),
                    cookies=owner_cookies,
                    headers=(sc.headers if sc is not None else cli_headers),
                    paths=pages, store=store,
                    identity="owner" if owner_cookies else None,
                    config=getattr(args, "runtime_config", None))
                for row in found:
                    _add_route(row, t)
            print(f"[RUNTIME] captured {len(route_objects)} total routes")

        if store is not None:
            store.add_routes(route_objects)
            store.derive_routes()
            counts = store.summary()
            graph = store.route_graph()
            print(f"[STORE] {counts['transactions']} transactions, "
                  f"{counts['routes']} routes, "
                  f"{len([r for r in graph if r['object_hint']])} object routes")
            store.close()
            store = None
        try:
            import route_rank
            by_consumer = {
                consumer: route_rank.rank_for(consumer, route_objects)
                for consumer in ("injection", "authz", "flow")
            }
            route_objects = route_rank.rank(route_objects)
            for consumer in ("authz", "injection"):
                top = by_consumer.get(consumer) or []
                if top:
                    print(f"[RANK] {consumer} top: " + ", ".join(
                        f"{r.get('method', 'GET')} {r.get('path')} "
                        f"({r.get('rank_score')})" for r in top[:3]))
            args.routes_by_consumer = by_consumer
        except Exception as exc:  # noqa: BLE001
            print(f"[RANK] failed: {exc}")
        args.route_list = route_objects
    except Exception as exc:  # noqa: BLE001
        print(f"[OBSERVE] failed: {exc}")
        args.route_list = route_objects

    scope_mod.set_har(getattr(args, "dump_requests", None))
    scope_mod.set_trace(getattr(args, "trace", False))

    # Determine which modules to run
    playbook_data = None
    if getattr(args, "playbook", None):
        try:
            playbook_data = methodology.playbook(args.playbook)
            methodology.ordered_modules(playbook_data, MODULES)
        except Exception as e:  # noqa: BLE001
            print(f"[!] playbook: {e}")
            sys.exit(2)
        print(f"[PLAYBOOK] {playbook_data.get('name', '(unnamed)')}: "
              f"{methodology.summarize(playbook_data)}")

    if args.full:
        selected = list(MODULES.keys())
    elif args.modules == "auto":
        if not args.hint:
            print("[PLAN] --modules auto needs --hint \"<task description>\"")
            sys.exit(2)
        text, matches = planner_mod.format_plan(args.hint)
        print(text)
        selected = [item["module"] for item in matches]
        if not selected:
            sys.exit(2)
    elif args.modules == "all" and playbook_data:
        selected = methodology.ordered_modules(playbook_data, MODULES)
    elif args.modules == "all":
        selected = list(MODULES.keys())
    else:
        selected = [m.strip().lower() for m in args.modules.split(",")]
        invalid = [m for m in selected if m not in MODULES]
        if invalid:
            print(f"[!] Unknown modules: {', '.join(invalid)}")
            print(f"    Available: {', '.join(MODULES.keys())}")
            sys.exit(1)

    if args.defi and "defi" not in selected:
        selected.append("defi")

    selected = profiles_mod.select(args.profile, selected,
                                   explicit=args.modules != "all" and not args.full)
    if not selected:
        print("[!] profile selected no modules")
        sys.exit(1)

    tool_registry = None
    tools_path = args.tools
    if tools_path is None:
        candidate = Path("tools.yaml")
        if candidate.is_file():
            tools_path = str(candidate)
    if tools_path:
        try:
            tool_registry = tools_mod.Registry.load(tools_path)
        except Exception as exc:  # noqa: BLE001
            print(f"[TOOLS] {exc}")
            sys.exit(2)
        missing, unknown = tool_registry.validate(selected, known=MODULES)
        if missing or unknown:
            print("[TOOLS] registry mismatch:")
            if missing:
                print(f"  missing entries: {', '.join(missing)}")
            if unknown:
                print(f"  unknown entries: {', '.join(unknown)}")
            sys.exit(2)
        summary = tool_registry.summary()
        print(f"[TOOLS] {summary['tools']} tools "
              f"({summary['dangerous']} dangerous) "
              f"sha256={summary['hash'][:16]}...")
        no_scope = [name for name in selected
                    if tool_registry.get(name).get("requires_scope") and sc is None]
        if no_scope:
            print(f"[TOOLS] warning: scope-required tools without an explicit "
                  f"scope context: {', '.join(no_scope)}")

    def tool_risk(name):
        return (tool_registry.risk_for(name, args) if tool_registry is not None
                else risk.risk_for_module(name, args))

    selected_risks = {}
    if mission_obj is not None:
        try:
            cli_allowed = risk.normalize_many(args.allow_risk)
        except ValueError as exc:
            print(f"[RISK] {exc}")
            sys.exit(2)
        added = cli_allowed - set(mission_obj.allowed_risk)
        if added:
            print(f"[RISK] CLI approval added: {', '.join(sorted(added))}")
            audit.record(
                action="risk_approval", tool="harness", risk=",".join(sorted(added)),
                approval="cli", scope_decision="allowed", status="approved",
                metadata={"added": sorted(added)})
        allowed_risk = set(mission_obj.allowed_risk) | cli_allowed
        denied = []
        for name in selected:
            r = tool_risk(name)
            selected_risks[name] = r
            ok, reason = mission_obj.permits_module(
                name, r, extra_allowed=allowed_risk)
            if not ok:
                denied.append((name, r, reason))
        if denied:
            print("[RISK] mission rejected the selected modules:")
            for name, r, reason in denied:
                print(f"  - {name} ({r}): {reason}")
            audit.record(
                action="risk_denied", tool="harness", status="denied",
                scope_decision="denied",
                metadata={"denied": [{"module": n, "risk": r, "reason": why}
                                     for n, r, why in denied]})
            sys.exit(2)
        mission_obj.allowed_risk = allowed_risk
        print("[RISK] " + ", ".join(f"{name}={r}" for name, r in selected_risks.items()))
        audit.record(
            action="mission_start", tool="harness", target=",".join(targets),
            risk="read", scope_decision="allowed", status="started",
            metadata={"modules": selected_risks,
                      "allowed_risk": sorted(allowed_risk),
                      "tools": tool_registry.summary()
                      if tool_registry is not None else None})
    else:
        selected_risks = {name: tool_risk(name) for name in selected}

    # Modules use this to keep state-changing probes (POST bodies, cache
    # seeding) off unless the mission explicitly approves that risk class.
    _approved = (set(mission_obj.allowed_risk) if mission_obj is not None
                 else set(risk.normalize_many(args.allow_risk)))
    args._allow_state_change = bool(
        _approved & {"state_change", "financial", "destructive"})

    print(f"\033[1;32m[*] Targets:\033[0m {', '.join(targets)}")
    print(f"\033[1;32m[*] Modules:\033[0m {', '.join(selected)}")
    print(f"\033[1;32m[*] Output:\033[0m  {args.output}")
    print(f"\033[1;32m[*] Start:\033[0m   {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")

    all_findings = []
    start = time.time()

    for mod_name in selected:
        mod_risk = selected_risks.get(mod_name, tool_risk(mod_name))
        if mission_obj is not None:
            try:
                mission_obj.check_stop()
                mission_obj.check_budget()
            except (mission_mod.StopRequested, mission_mod.BudgetExceeded) as exc:
                print(f"\033[1;33m[STOP]\033[0m {exc}")
                audit.record(
                    action="stop", tool="mission", risk=mod_risk,
                    status="aborted", error=str(exc),
                    metadata={"module": mod_name})
                break
        if audit.enabled():
            audit.record(
                action="module_start", tool=mod_name, target=",".join(targets),
                risk=mod_risk, scope_decision="allowed", status="started")
        _, mod = MODULES[mod_name]
        before = len(all_findings)
        started = time.time()
        status = "ok"
        error = ""
        try:
            run_module(mod_name, mod, targets, args, all_findings)
            if mission_obj is not None:
                mission_obj.check_stop()
                mission_obj.check_budget()
        except (mission_mod.StopRequested, mission_mod.BudgetExceeded,
                scope_mod.ScopeViolation) as exc:
            status = "stopped"
            error = str(exc)
            print(f"\033[1;33m[STOP]\033[0m {mod_name}: {exc}")
        finally:
            if audit.enabled():
                audit.record(
                    action="module_end", tool=mod_name, risk=mod_risk,
                    status=status, error=error,
                    duration_ms=int((time.time() - started) * 1000),
                    metadata={"findings": len(all_findings) - before})
        if status != "ok":
            break

    all_findings, _ = filter_catchall(all_findings, targets,
                                      getattr(args, "identities", None))
    all_findings = findings_mod.finalize(all_findings)
    if getattr(args, "noise", None):
        prof = noise_mod.NoiseProfile(args.noise)
        all_findings, dropped = prof.filter(all_findings)
        if dropped:
            print(f"\n\033[1;33m[NOISE]\033[0m suppressed {len(dropped)} "
                  f"known false positive(s) from {args.noise}")
    if getattr(args, "outcomes", None):
        try:
            count = cov.load_outcomes(args.outcomes)
            print(f"\n\033[1;32m[OUTCOMES]\033[0m loaded {count} coverage "
                  f"outcome(s) from {args.outcomes}")
        except Exception as exc:  # noqa: BLE001
            print(f"[!] outcomes: {exc}")
            sys.exit(2)
    cov.mark_findings(all_findings)
    cov.save()
    ledger.save()
    cov_stats = cov.summary()
    print(f"\n\033[1;32m[COVERAGE]\033[0m {cov_stats['paths']} paths "
          f"({cov_stats['vulnerable']} vulnerable) -> {cov.path}")

    elapsed = time.time() - start

    # Summary
    print(f"\n\033[1;32m{'═'*60}\033[0m")
    print(f"\033[1;32m SCAN COMPLETE\033[0m  ({elapsed:.1f}s)")
    print(f"\033[1;32m{'═'*60}\033[0m")

    by_sev = {}
    for f in all_findings:
        s = f.get("severity", "INFO")
        by_sev[s] = by_sev.get(s, 0) + 1

    for sev, color in [("CRITICAL", "\033[1;31m"), ("HIGH", "\033[0;31m"),
                        ("MEDIUM", "\033[0;33m"), ("LOW", "\033[0;34m"), ("INFO", "\033[0;37m")]:
        cnt = by_sev.get(sev, 0)
        if cnt:
            print(f"  {color}{sev}\033[0m: {cnt}")

    print(f"\n  Total: {len(all_findings)} findings across {len(targets)} target(s)")

    if scope_mod.BLOCKED:
        print(f"\n\033[1;33m[SCOPE]\033[0m blocked "
              f"{len(scope_mod.BLOCKED)} out-of-scope request(s)")

    audit_info = None
    if audit.enabled():
        audit.record(
            action="run_end", tool="harness", target=",".join(targets),
            risk="read", status="ok",
            metadata={"findings": len(all_findings),
                      "blocked": len(scope_mod.BLOCKED),
                      "mission_requests": mission_obj.request_count
                      if mission_obj is not None else None})
        integrity_ok, integrity_errors, audit_info = verify_run_integrity(
            audit_path, mission_obj, mission_hash_start,
            scope_path, scope_hash_start)
        if not integrity_ok:
            print("[AUDIT] report gate failed:")
            for error in integrity_errors:
                print(f"  - {error}")
            print("[AUDIT] refusing to generate a report from an unverified run")
            if getattr(args, "oob_handle", None):
                args.oob_handle.stop()
            if getattr(args, "dump_requests", None):
                count = scope_mod.write_har(args.dump_requests)
                print(f"[HAR] wrote {count} exchange(s) -> {args.dump_requests}")
            return 1
        print(f"[AUDIT] report gate PASS: {audit_info.get('chain_reason')}")

    # Always produce a report: a clean result is still an assessment
    # deliverable with methodology coverage and an empty attack-path set.
    report_findings = (all_findings if args.no_redact
                       else redact.redact_all(all_findings))
    corpus_view = cov.corpus_view(discovered_routes,
                                  findings=report_findings)
    corpus_path = Path(args.output) / "corpus_inventory.json"
    corpus_path.write_text(json.dumps(corpus_view, indent=2, sort_keys=True))
    print(f"[CORPUS] {corpus_view['transactions']} transaction(s), "
          f"{len(corpus_view['untested_endpoints'])} discovered-but-untested, "
          f"{len(corpus_view['inventory'].get('cross_role_objects') or {})} "
          "cross-role object(s)")

    exposure_context = {}
    if getattr(args, "exposure_context", None):
        try:
            exposure_context = json.load(open(args.exposure_context))
        except (OSError, ValueError) as exc:
            print(f"[EXPOSURE] cannot read context: {exc}")
            exposure_context = {}
    exposure_result = exposure_mod.score(exposure_mod.signals_from_findings(
        report_findings,
        internet_exposure=exposure_context.get("internet_exposure"),
        business_criticality=exposure_context.get("business_criticality"),
        credentials=exposure_context.get("credentials")))
    exposure_path = Path(args.output) / "exposure.json"
    exposure_path.write_text(json.dumps(exposure_result, indent=2,
                                        sort_keys=True))
    if exposure_result.get("status") == "scored":
        print(f"[EXPOSURE] {exposure_result['score']}/100 "
              f"({exposure_result['band']}), coverage "
              f"{exposure_result['coverage']:.0%}")
    else:
        print(f"[EXPOSURE] not scored: {exposure_result.get('reason')}")

    cve_result = None
    if getattr(args, "kev_feed", None):
        technologies = []
        if getattr(args, "technologies", None):
            try:
                technologies = json.load(open(args.technologies))
            except (OSError, ValueError) as exc:
                print(f"[CVE] cannot read technologies: {exc}")
        else:
            seen = set()
            for finding in report_findings:
                name = finding.get("technology") or finding.get("product")
                if name and name not in seen:
                    seen.add(name)
                    technologies.append({
                        "name": name,
                        "version": finding.get("technology_version")})
        if technologies:
            try:
                kev = json.load(open(args.kev_feed))
                epss = (json.load(open(args.epss_feed))
                        if getattr(args, "epss_feed", None) else None)
                cve_result = cve_mod.correlate(technologies, kev, epss)
                (Path(args.output) / "cve_correlation.json").write_text(
                    json.dumps(cve_result, indent=2, sort_keys=True))
                print(f"[CVE] {cve_result['count']} unverified candidate(s) "
                      f"from {cve_result['status']} KEV snapshot")
            except (OSError, ValueError, TypeError) as exc:
                print(f"[CVE] correlation skipped: {exc}")
        else:
            print("[CVE] no technologies supplied or derived; skipping")

    generate_report(report_findings, args.output, targets, scope=sc,
                    selected_modules=selected,
                    graph_input=getattr(args, "graph_input", None),
                    coverage=cov, audit_info=audit_info,
                    exposure=exposure_result, cve=cve_result,
                    corpus=corpus_view)

    if getattr(args, "oob_handle", None):
        args.oob_handle.stop()
    if getattr(args, "dump_requests", None):
        count = scope_mod.write_har(args.dump_requests)
        print(f"[HAR] wrote {count} exchange(s) -> {args.dump_requests}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
