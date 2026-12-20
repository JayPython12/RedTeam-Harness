#!/usr/bin/env python3
"""nuclei_scan.py - policy-gated nuclei runner + JSONL lead ingestion.

Adapted from the nuclei-scan workflow. A nuclei match is a lead, never a
confirmed finding: ingestion emits candidate findings with provenance=import
for replay/evidence, plus an idempotent summary of skipped/out-of-scope lines.

Policy gates:
  * targets must pass the engagement scope (scoped or explicit --unscoped)
  * passive policy refuses to run nuclei (scanner ban / tight rate limit)
  * default active-safe profile: medium+ severity, dangerous tags excluded,
    offline templates (-duc), interactsh off (-ni), explicit rate limit
  * never runs -update-templates; loud flags require --policy loud

Usage:
  python3 nuclei_scan.py run -t https://example.test --scope scope.yaml \
      --name baseline --out nuclei-out/baseline.jsonl --dry-run
  python3 nuclei_scan.py ingest nuclei-out/baseline.jsonl --scope scope.yaml \
      --output nuclei-out/findings.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import urlparse

DANGEROUS_TAGS = ("dos", "intrusive", "fts", "fuzz", "brute-force",
                  "network", "headless", "oast")
SAFE_SEVERITIES = "critical,high,medium"
MAX_LINE = 64 * 1024
MAX_FILE = 256 * 1024 * 1024
MAX_RECORDS = 50000
SEV_MAP = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
           "low": "LOW", "info": "INFO", "unknown": "INFO"}
FORBIDDEN_FLAGS = ("-update-templates", "-ut", "-iserver", "-interactsh-server")


class ScanPolicyError(Exception):
    pass


def _scope_from_args(args):
    if not (getattr(args, "scope", None) or getattr(args, "unscoped", False)):
        raise ScanPolicyError(
            "scope required: pass --scope FILE or --unscoped explicitly")
    import scope as scope_mod
    return scope_mod.resolve_scope(
        getattr(args, "scope", None), getattr(args, "unscoped", False),
        engagement="nuclei-scan")


def _read_targets(args, sc):
    items = list(getattr(args, "target", None) or [])
    if getattr(args, "list", None):
        try:
            items += [line.strip() for line in
                      Path(args.list).read_text().splitlines()
                      if line.strip() and not line.startswith("#")]
        except OSError as exc:
            raise ScanPolicyError(f"cannot read target list: {exc}")
    if not items:
        raise ScanPolicyError("at least one target or --list is required")
    in_scope, rejected = [], []
    for raw in items:
        url = raw if raw.startswith(("http://", "https://")) else "https://" + raw
        if sc.permits_url(url):
            in_scope.append(raw)
        else:
            rejected.append(raw)
    if rejected:
        raise ScanPolicyError(
            "refusing out-of-scope targets: " + ", ".join(rejected))
    return in_scope


def build_nuclei_command(targets, out_path, *, scope=None, policy="active-safe",
                         severity=SAFE_SEVERITIES, tags="", exclude_tags="",
                         rate_limit=20, concurrency=25, bulk_size=25,
                         headers=None, dast=False, extra=None,
                         templates_dir=None, binary="nuclei"):
    if policy not in ("active-safe", "loud", "passive"):
        raise ScanPolicyError("policy must be passive, active-safe or loud")
    if policy == "passive":
        raise ScanPolicyError(
            "passive policy: nuclei is an active scanner and must not run")
    extra = list(extra or [])
    for token in extra:
        if token in FORBIDDEN_FLAGS or str(token).startswith("-update"):
            raise ScanPolicyError(f"forbidden nuclei flag: {token}")
    if dast and policy != "loud":
        raise ScanPolicyError("-dast requires explicit --policy loud")
    if not targets:
        raise ScanPolicyError("no in-scope targets")
    rl = max(1, int(rate_limit or 20))
    if scope is not None and getattr(scope, "max_rps", None):
        rl = min(rl, max(1, int(scope.max_rps)))
    if policy == "active-safe":
        excludes = [t.strip() for t in (exclude_tags or "").split(",")
                    if t.strip()]
        for tag in DANGEROUS_TAGS:
            if tag not in excludes:
                excludes.append(tag)
    else:
        excludes = [t.strip() for t in (exclude_tags or "").split(",")
                    if t.strip()]
        for tag in ("dos",):
            if tag not in excludes and tag not in (tags or "").split(","):
                excludes.append(tag)
    cmd = [binary, "-u", targets[0]]
    for target in targets[1:]:
        cmd += ["-u", target]
    cmd += ["-jsonl", "-o", str(out_path), "-duc", "-ni", "-nc", "-stats"]
    if severity:
        cmd += ["-severity", str(severity)]
    if tags:
        cmd += ["-tags", str(tags)]
    if excludes:
        cmd += ["-etags", ",".join(excludes)]
    cmd += ["-rl", str(rl), "-c", str(int(concurrency)),
            "-bs", str(int(bulk_size))]
    if templates_dir:
        cmd += ["-t", str(templates_dir)]
    for header in headers or []:
        cmd += ["-H", str(header)]
    if dast:
        cmd.append("-dast")
    cmd += extra
    return cmd


def run_scan(args):
    sc = _scope_from_args(args)
    targets = _read_targets(args, sc)
    out_dir = Path(args.output).parent if args.output else Path("nuclei-out")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = Path(args.output) if args.output else \
        out_dir / f"{(args.name or 'baseline')}.jsonl"
    cmd = build_nuclei_command(
        targets, out_path, scope=sc, policy=args.policy,
        severity=args.severity, tags=args.tags,
        exclude_tags=args.exclude_tags, rate_limit=args.rate_limit,
        concurrency=args.concurrency, bulk_size=args.bulk_size,
        headers=args.header, dast=args.dast, extra=args.extra,
        templates_dir=args.templates, binary=args.binary)
    if args.dry_run:
        print(json.dumps({"command": cmd, "targets": targets,
                          "policy": args.policy,
                          "scope": sc.summary()}, indent=2))
        return 0
    binary = shutil.which(args.binary)
    if not binary:
        print(f"[!] nuclei binary not found: {args.binary}", file=sys.stderr)
        return 2
    cmd[0] = binary
    templates = args.templates or os.environ.get("NUCLEI_TEMPLATES_DIR",
                                                 "/opt/nuclei-templates")
    if not Path(templates).exists():
        print(f"[!] nuclei templates directory not found: {templates} "
              "(refusing to run -update-templates)", file=sys.stderr)
        return 2
    import scope as scope_mod
    try:
        proc = scope_mod.guarded_subprocess_run(cmd, scope=sc, targets=targets)
    except Exception as exc:  # noqa: BLE001
        print(f"[!] nuclei failed to launch: {exc}", file=sys.stderr)
        return 2
    print(f"[nuclei] exit={proc.returncode} output={out_path}")
    return proc.returncode


def ingest_jsonl(path, scope=None, *, max_bytes=MAX_FILE,
                 max_records=MAX_RECORDS):
    """Bounded, untrusted JSONL reader. Returns (records, stats)."""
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


def ingest_nuclei(path, scope=None, output=None):
    records, stats = ingest_jsonl(path)
    findings, leads, seen = [], [], set()
    out_of_scope = 0
    for obj in records:
        matched = str(obj.get("matched-at") or obj.get("host") or
                      obj.get("url") or "")
        url = matched if matched.startswith(("http://", "https://")) else (
            "http://" + matched if matched else "")
        host = (urlparse(url).hostname or str(obj.get("host") or "")).lower()
        if scope is not None:
            probe = url or host
            if not probe or not scope.permits_url(probe):
                out_of_scope += 1
                continue
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        template_id = str(obj.get("template-id") or obj.get("templateID") or
                          obj.get("template") or "unknown")
        name = str(info.get("name") or template_id)
        severity = SEV_MAP.get(str(info.get("severity") or "info").lower(),
                               "INFO")
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        extracted = obj.get("extracted-results") or []
        if not isinstance(extracted, list):
            extracted = [extracted]
        extracted = [str(item)[:200] for item in extracted[:20]]
        key = (template_id, url or host, tuple(extracted))
        if key in seen:
            continue
        seen.add(key)
        response = str(obj.get("response") or "")[:400]
        evidence = response or (", ".join(extracted) if extracted else
                                f"matched-at={matched}")
        finding = {
            "module": "nuclei",
            "source": "nuclei",
            "provenance": "import",
            "confidence": "candidate",
            "severity": severity,
            "title": f"nuclei lead: {name}",
            "url": url or matched,
            "detail": (f"template={template_id} tags={','.join(map(str, tags))} "
                       "- template match is a lead; reproduce before reporting"),
            "evidence": evidence,
            "template_id": template_id,
            "extracted_results": extracted,
            "matched_at": matched,
        }
        findings.append(finding)
        leads.append({"template_id": template_id, "name": name,
                      "severity": severity, "matched_at": matched,
                      "extracted_results": extracted})
    summary = {
        "format": "nuclei-jsonl",
        "events": len(records),
        "leads": len(leads),
        "findings_written": len(findings),
        "out_of_scope": out_of_scope,
        "skipped": stats["skipped"],
        "oversized_lines": stats["oversized_lines"],
        "invalid_lines": stats["invalid_lines"],
        "over_cap": stats["over_cap"],
        "truncated": stats["truncated"],
        "note": "matches are candidate leads, not confirmed findings",
    }
    if output:
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        Path(output).write_text(json.dumps(findings, indent=2))
    return summary, findings


def _main(argv=None):
    ap = argparse.ArgumentParser(description="Policy-gated nuclei helper")
    sub = ap.add_subparsers(dest="cmd")

    run = sub.add_parser("run", help="build (or execute) a nuclei pass")
    run.add_argument("-t", "--target", action="append", default=[])
    run.add_argument("-l", "--list")
    run.add_argument("--scope")
    run.add_argument("--unscoped", "--no-scope", dest="unscoped",
                     action="store_true")
    run.add_argument("--policy", default="active-safe",
                     choices=["passive", "active-safe", "loud"])
    run.add_argument("--name", default="baseline")
    run.add_argument("--out", "--output", dest="output",
                     default="nuclei-out/baseline.jsonl")
    run.add_argument("--severity", default=SAFE_SEVERITIES)
    run.add_argument("--tags", default="")
    run.add_argument("--exclude-tags", default="")
    run.add_argument("--rate-limit", type=int, default=20)
    run.add_argument("--concurrency", type=int, default=25)
    run.add_argument("--bulk-size", type=int, default=25)
    run.add_argument("--header", action="append", default=[])
    run.add_argument("--templates")
    run.add_argument("--binary", default="nuclei")
    run.add_argument("--dast", action="store_true")
    run.add_argument("--extra", action="append", default=[])
    run.add_argument("--dry-run", action="store_true")

    ing = sub.add_parser("ingest", help="ingest nuclei JSONL as candidate leads")
    ing.add_argument("input")
    ing.add_argument("--scope")
    ing.add_argument("--unscoped", "--no-scope", dest="unscoped",
                     action="store_true")
    ing.add_argument("--output")

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 2
    try:
        if args.cmd == "run":
            return run_scan(args)
        if args.cmd == "ingest":
            sc = _scope_from_args(args)
            summary, _ = ingest_nuclei(args.input, scope=sc,
                                       output=args.output)
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0
    except (ScanPolicyError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(_main())
