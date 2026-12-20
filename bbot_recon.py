#!/usr/bin/env python3
"""bbot_recon.py - policy-gated bbot runner + event-graph lead ingestion.

Adapted from the bbot-recon workflow. Passive mode uses seeds only (-s);
active-safe mode uses -t for in-scope targets; loud modules require an explicit
--policy loud and explicit --modules. --no-deps is always passed because the
environment is expected to have bbot module dependencies preinstalled.

Ingestion routes events by scope_distance first:
  * scope_distance == 0: DNS/IP/port/URL become assets; FINDING/VULNERABILITY
    become candidate leads (provenance=import), never confirmed findings
  * scope_distance > 0: intel facts only, never assets/scope/findings
  * EMAIL_ADDRESS: intel facts only

Usage:
  python3 bbot_recon.py run -t example.test --scope scope.yaml \
      --policy passive --name passive-subdoms --dry-run
  python3 bbot_recon.py ingest bbot-output/passive-subdoms/output.json \
      --scope scope.yaml --output bbot-output/findings.json
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from urllib.parse import urlparse

PASSIVE_MODULES = [
    "crt", "crt_db", "certspotter", "dnsdumpster", "hackertarget", "anubisdb",
    "rapiddns", "subdomaincenter", "urlscan", "myssl", "wayback", "asn",
    "shodan_idb", "ipneighbor",
]
ACTIVE_MODULES = [
    "dnsresolve", "dnscommonsrv", "baddns", "baddns_direct", "baddns_zone",
    "sslcert", "robots", "securitytxt", "oauth", "graphql_introspection",
    "fingerprintx", "reflected_parameters", "retirejs", "badsecrets",
    "gowitness", "filedownload", "hunt",
]
LOUD_MODULES = [
    "paramminer_getparams", "paramminer_headers", "paramminer_cookies",
    "virtualhost", "waf_bypass", "bypass403", "dnsbrute",
    "dnsbrute_mutations", "portscan", "lightfuzz", "nuclei", "legba", "medusa",
    "host_header", "url_manipulation", "generic_ssrf",
]
PASSIVE_ONLY = set(PASSIVE_MODULES)
LOUD_SET = set(LOUD_MODULES)
ASSET_TYPES = {"DNS_NAME", "IP_ADDRESS", "OPEN_TCP_PORT", "URL"}
FINDING_TYPES = {"FINDING", "VULNERABILITY"}
MAX_LINE = 64 * 1024
MAX_FILE = 256 * 1024 * 1024
MAX_RECORDS = 50000
SEV_MAP = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
           "low": "LOW", "info": "INFO", "unknown": "INFO"}


class BbotPolicyError(Exception):
    pass


def _scope_from_args(args):
    if not (getattr(args, "scope", None) or getattr(args, "unscoped", False)):
        raise BbotPolicyError(
            "scope required: pass --scope FILE or --unscoped explicitly")
    import scope as scope_mod
    return scope_mod.resolve_scope(
        getattr(args, "scope", None), getattr(args, "unscoped", False),
        engagement="bbot-recon")


def _read_targets(args, sc):
    items = []
    for raw in list(getattr(args, "target", None) or []) + \
            list(getattr(args, "seed", None) or []):
        if raw:
            items.append(str(raw).strip())
    if not items:
        raise BbotPolicyError("at least one target/seed is required")
    in_scope, rejected = [], []
    for raw in items:
        if "://" in raw:
            probe = raw
        elif "/" in raw and raw.replace(".", "").replace("/", "").isdigit():
            probe = "https://" + raw.split("/", 1)[0] + "/"
        else:
            probe = "https://" + raw
        if sc.permits_url(probe):
            in_scope.append(raw)
        else:
            rejected.append(raw)
    if rejected:
        raise BbotPolicyError(
            "refusing out-of-scope targets: " + ", ".join(rejected))
    return in_scope


def _module_list(args, policy):
    provided = [m.strip() for m in (args.modules or "").split(",") if m.strip()]
    if any("kitchen-sink" in m.lower() for m in provided):
        raise BbotPolicyError("kitchen-sink preset is never allowed")
    if policy == "passive":
        modules = provided or list(PASSIVE_MODULES)
        bad = [m for m in modules if m not in PASSIVE_ONLY]
        if bad:
            raise BbotPolicyError(
                "passive policy cannot run active/loud modules: " +
                ", ".join(bad))
        return modules
    if policy == "active-safe":
        modules = provided or list(ACTIVE_MODULES)
        bad = [m for m in modules if m in LOUD_SET]
        if bad:
            raise BbotPolicyError(
                "loud modules require --policy loud: " + ", ".join(bad))
        return modules
    if not provided:
        raise BbotPolicyError(
            "loud policy requires an explicit --modules list")
    return provided


def build_bbot_command(targets, outdir, name, *, scope=None, policy="passive",
                       modules=None, strict_scope=False, exclude_cdn=False,
                       user_agent="", config=None, extra=None,
                       binary="bbot"):
    if policy not in ("passive", "active-safe", "loud"):
        raise BbotPolicyError("policy must be passive, active-safe or loud")
    if not targets:
        raise BbotPolicyError("no in-scope targets")
    flags = []
    if policy == "passive":
        for target in targets:
            flags += ["-s", str(target)]
    else:
        for target in targets:
            flags += ["-t", str(target)]
    module_list = list(modules or (
        PASSIVE_MODULES if policy == "passive" else ACTIVE_MODULES))
    if any("kitchen-sink" in str(m).lower() for m in module_list):
        raise BbotPolicyError("kitchen-sink preset is never allowed")
    if policy == "passive" and any(m not in PASSIVE_ONLY for m in module_list):
        raise BbotPolicyError("passive policy allows passive modules only")
    if policy == "active-safe" and any(m in LOUD_SET for m in module_list):
        raise BbotPolicyError("active-safe policy cannot include loud modules")
    cmd = [binary] + flags
    cmd += ["-m", ",".join(module_list)]
    cmd += ["-n", str(name or "recon"), "-om", "json,txt",
            "-o", str(outdir), "-y", "--no-deps"]
    if strict_scope:
        cmd.append("--strict-scope")
    if exclude_cdn:
        cmd.append("--exclude-cdn")
    if user_agent:
        cmd += ["--user-agent", str(user_agent)]
    for item in config or []:
        cmd += ["-c", str(item)]
    extra = list(extra or [])
    if any("kitchen-sink" in str(x).lower() for x in extra):
        raise BbotPolicyError("kitchen-sink preset is never allowed")
    cmd += extra
    return cmd


def run_scan(args):
    sc = _scope_from_args(args)
    targets = _read_targets(args, sc)
    modules = _module_list(args, args.policy)
    outdir = args.output or "bbot-output"
    cmd = build_bbot_command(
        targets, outdir, args.name, scope=sc, policy=args.policy,
        modules=modules, strict_scope=args.strict_scope,
        exclude_cdn=args.exclude_cdn, user_agent=args.user_agent,
        config=args.config, extra=args.extra, binary=args.binary)
    if args.dry_run:
        print(json.dumps({"command": cmd, "targets": targets,
                          "policy": args.policy, "mode": args.policy,
                          "scope": sc.summary()}, indent=2))
        return 0
    binary = shutil.which(args.binary)
    if not binary:
        print(f"[!] bbot binary not found: {args.binary}", file=sys.stderr)
        return 2
    cmd[0] = binary
    Path(outdir).mkdir(parents=True, exist_ok=True)
    import scope as scope_mod
    try:
        proc = scope_mod.guarded_subprocess_run(cmd, scope=sc, targets=targets)
    except Exception as exc:  # noqa: BLE001
        print(f"[!] bbot failed to launch: {exc}", file=sys.stderr)
        return 2
    print(f"[bbot] exit={proc.returncode} output={outdir}")
    return proc.returncode


def _read_events(path, max_bytes=MAX_FILE, max_records=MAX_RECORDS):
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"file not found: {path}")
    size = target.stat().st_size
    if size > max_bytes:
        raise ValueError(f"file exceeds {max_bytes} bytes: {size}")
    records, stats = [], {"lines": 0, "skipped": 0, "oversized_lines": 0,
                          "invalid_lines": 0, "over_cap": False,
                          "truncated": False}
    with target.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stats["lines"] += 1
            if len(line.encode("utf-8", "replace")) > MAX_LINE:
                stats["oversized_lines"] += 1
                stats["skipped"] += 1
                continue
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                stats["invalid_lines"] += 1
                stats["skipped"] += 1
                continue
            if not isinstance(obj, dict):
                stats["invalid_lines"] += 1
                stats["skipped"] += 1
                continue
            if len(records) >= max_records:
                stats["over_cap"] = True
                stats["truncated"] = True
                break
            records.append(obj)
    return records, stats


def _event_host(event):
    host = str(event.get("host") or "").strip().lower()
    if host:
        return host
    data = str(event.get("data") or "").strip()
    if data.startswith(("http://", "https://")):
        return (urlparse(data).hostname or "").lower()
    if event.get("type") in ("DNS_NAME", "OPEN_TCP_PORT"):
        return data.split(":", 1)[0].lower()
    return ""


def _event_url(event, host):
    raw = str(event.get("url") or "").strip()
    if raw.startswith(("http://", "https://")):
        return raw
    data = str(event.get("data") or "").strip()
    if data.startswith(("http://", "https://")):
        return data
    if host:
        return "http://" + host
    return data


def ingest_bbot(path, scope=None, output=None, intel_output=None):
    records, stats = _read_events(path)
    assets, findings, intel, seen_assets, seen_findings, seen_intel = \
        [], [], [], set(), set(), set()
    out_of_scope = 0
    for event in records:
        etype = str(event.get("type") or "").upper()
        data = str(event.get("data") or "")
        host = _event_host(event)
        url = _event_url(event, host)
        try:
            distance = int(event.get("scope_distance"))
        except (TypeError, ValueError):
            distance = 0 if (scope is None or
                             (url and scope.permits_url(url))) else 1
        in_scope = distance == 0
        if in_scope and scope is not None:
            probe = url if url.startswith(("http://", "https://")) else (
                "http://" + host if host else data)
            if probe and not scope.permits_url(probe):
                in_scope = False
        if etype in ("EMAIL_ADDRESS", "EMAIL"):
            key = ("EMAIL_ADDRESS", data)
            if key not in seen_intel:
                seen_intel.add(key)
                intel.append({
                    "type": "EMAIL_ADDRESS", "data": data[:500],
                    "host": host, "module": event.get("module"),
                    "tags": list(event.get("tags") or []),
                    "scope_distance": distance,
                    "source": "third_party_intel",
                })
            continue

        if not in_scope:
            if data:
                out_of_scope += 1
                key = (etype, data, host)
                if key not in seen_intel:
                    seen_intel.add(key)
                    intel.append({
                        "type": etype, "data": data[:500], "host": host,
                        "module": event.get("module"),
                        "tags": list(event.get("tags") or []),
                        "scope_distance": distance,
                        "source": "third_party_intel",
                    })
            continue

        if etype in ASSET_TYPES:
            key = (etype, data, host,
                   tuple(event.get("resolved_hosts") or []))
            if key not in seen_assets:
                seen_assets.add(key)
                assets.append({
                    "type": etype, "data": data[:500], "host": host,
                    "resolved_hosts": list(event.get("resolved_hosts") or []),
                    "tags": list(event.get("tags") or []),
                    "module": event.get("module"),
                    "scope_distance": distance,
                })
            continue

        if etype in FINDING_TYPES:
            severity = SEV_MAP.get(
                str(event.get("severity") or "").lower(), "INFO")
            description = str(event.get("description") or data)
            key = (etype, data, host, url)
            if key in seen_findings:
                continue
            seen_findings.add(key)
            findings.append({
                "module": "bbot",
                "source": "bbot",
                "provenance": "import",
                "confidence": "candidate",
                "severity": severity,
                "title": f"bbot lead: {data[:100] or etype}",
                "url": url,
                "detail": (f"event={etype} module={event.get('module')} "
                           f"scope_distance={distance} - lead only; verify "
                           "independently before reporting"),
                "evidence": description[:400],
                "tags": list(event.get("tags") or []),
                "scan_name": event.get("scan_name"),
            })

    summary = {
        "format": "bbot-jsonl",
        "events": len(records),
        "assets": len(assets),
        "leads": len(findings),
        "findings_written": len(findings),
        "intel_facts": len(intel),
        "out_of_scope": out_of_scope,
        "skipped": stats["skipped"],
        "oversized_lines": stats["oversized_lines"],
        "invalid_lines": stats["invalid_lines"],
        "over_cap": stats["over_cap"],
        "truncated": stats["truncated"],
        "note": "scope_distance>0 events and emails are intel only",
    }
    if output:
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        Path(output).write_text(json.dumps(findings, indent=2))
    if intel_output:
        Path(intel_output).parent.mkdir(parents=True, exist_ok=True)
        Path(intel_output).write_text(json.dumps(
            {"assets": assets, "intel": intel}, indent=2))
    return summary, findings, assets, intel


def _main(argv=None):
    ap = argparse.ArgumentParser(description="Policy-gated bbot recon helper")
    sub = ap.add_subparsers(dest="cmd")

    run = sub.add_parser("run", help="build (or execute) a bbot scan")
    run.add_argument("-t", "--target", action="append", default=[])
    run.add_argument("--seed", action="append", default=[])
    run.add_argument("--scope")
    run.add_argument("--unscoped", "--no-scope", dest="unscoped",
                     action="store_true")
    run.add_argument("--policy", default="passive",
                     choices=["passive", "active-safe", "loud"])
    run.add_argument("--modules", default="")
    run.add_argument("--name", default="recon")
    run.add_argument("-o", "--output", default="bbot-output")
    run.add_argument("--strict-scope", action="store_true")
    run.add_argument("--exclude-cdn", action="store_true")
    run.add_argument("--user-agent", default="")
    run.add_argument("--config", action="append", default=[])
    run.add_argument("--extra", action="append", default=[])
    run.add_argument("--binary", default="bbot")
    run.add_argument("--dry-run", action="store_true")

    ing = sub.add_parser("ingest", help="ingest bbot output.json")
    ing.add_argument("input")
    ing.add_argument("--scope")
    ing.add_argument("--unscoped", "--no-scope", dest="unscoped",
                     action="store_true")
    ing.add_argument("--output")
    ing.add_argument("--intel")

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 2
    try:
        if args.cmd == "run":
            return run_scan(args)
        if args.cmd == "ingest":
            sc = _scope_from_args(args)
            summary, _, _, _ = ingest_bbot(
                args.input, scope=sc, output=args.output,
                intel_output=args.intel)
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0
    except (BbotPolicyError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(_main())
