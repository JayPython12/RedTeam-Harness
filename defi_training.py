#!/usr/bin/env python3
"""defi_training.py - ingest 2025-2026 DeFi incident/PoC repositories and
train the harness with distilled, licence-safe material.

What it produces
----------------
  knowledge/defi_training/incidents.jsonl   metadata-only incident records
  knowledge/defi_training/stats.json        counts by class/source/year/chain
  knowledge/defi_training/solidity_rules.json  derived source-scan rules
  knowledge/defi_training/SOURCES.md        attribution + licence status
  knowledge/defi_training/README.md         corpus summary
  skills/defi/<class>/SKILL.md              our own distilled playbooks
  skills/defi/README.md                     class index

Hard rules
----------
  * Only 2025-2026 by default (`--since/--until`).
  * Two upstream repos have no licence: we store facts/paths only, never
    their Solidity or Markdown. The third is MIT; we still keep the same
    metadata-only shape for uniformity.
  * The skills are written by us from CLASS_GUIDE, not copied.

Usage
-----
  python3 defi_training.py ingest --repos /tmp/opencode/defi_training/repos
  python3 defi_training.py stats
  python3 defi_training.py skills
  python3 defi_training.py rules --print-src-audit
  python3 defi_training.py verify
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from modules import defi_incidents as di  # noqa: E402

OUT_DIR = os.path.join(HERE, "knowledge", "defi_training")
SKILL_DIR = os.path.join(HERE, "skills", "defi")
DEFAULT_REPOS = os.environ.get(
    "DEFI_TRAINING_REPOS", "/tmp/opencode/defi_training/repos")

# Derived source-review rules. These complement the `sol-*` rules already in
# src_audit.py and target the classes that dominate the 2025-2026 corpus.
SOLIDITY_RULES = [
    {
        "id": "sol-tx-origin-auth",
        "title": "Authorization uses tx.origin",
        "severity": "HIGH", "cwe": "CWE-287",
        "pattern": r"\b(?:require|if)\s*\([^;]*\btx\.origin\b",
        "note": "Phishing/contract intermediary bypass; use msg.sender + roles.",
        "requires": [r"\b(?:onlyOwner|require|if)\b"], "absent": [],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-delegatecall-data",
        "title": "delegatecall with caller-supplied calldata",
        "severity": "HIGH", "cwe": "CWE-829",
        "pattern": r"\.delegatecall\s*\(\s*(?:_?data|calldata|payload|_payload|abi\.encode)",
        "note": "Target/selector must be immutable or allowlisted; never forward user calldata.",
        "requires": [r"\.delegatecall\s*\("],
        "absent": [r"\bimmutable\b", r"allowlist|whitelist"],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-arbitrary-call-data",
        "title": "Raw call with caller-supplied calldata",
        "severity": "HIGH", "cwe": "CWE-829",
        "pattern": r"\.call\s*(?:\{[^;]*\}\s*)?\(\s*(?:_?data|calldata|payload|_payload)\b",
        "note": "Allowlist target+selector or verify msg.sender before forwarding.",
        "requires": [r"\.call\s*\("], "absent": [r"allowlist|whitelist"],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-spot-reserve-price",
        "title": "Price from AMM spot reserves / slot0",
        "severity": "HIGH", "cwe": "CWE-682",
        "pattern": r"\b(?:getReserves\s*\(|slot0\s*\(|balanceOf\s*\(\s*(?:pair|pool)\b)",
        "note": "Flash-manipulable; use a long TWAP or Chainlink + heartbeat.",
        "requires": [r"\b(?:price|oracle|quote|reserve)\b"],
        "absent": [r"twap|observe\s*\(|consult\s*\("],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-ecrecover-manual",
        "title": "Manual ecrecover without domain separation",
        "severity": "HIGH", "cwe": "CWE-347",
        "pattern": r"\becrecover\s*\(",
        "note": "Use EIP-712 + nonce + deadline; check low-s; bind chainId/contract.",
        "requires": [r"\becrecover\s*\("],
        "absent": [r"EIP712|DOMAIN_SEPARATOR|toTypedDataHash|SignatureChecker"],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-permit-no-nonce",
        "title": "Permit/signature path without a consumed nonce",
        "severity": "MEDIUM", "cwe": "CWE-347",
        "pattern": r"\bpermit\s*\(",
        "note": "Consume a per-signer nonce and enforce a deadline.",
        "requires": [r"\bpermit\s*\("],
        "absent": [r"nonces?\s*\(|_useNonce|deadline"],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-flashloan-callback-unauth",
        "title": "Flash-loan callback does not verify the initiator",
        "severity": "HIGH", "cwe": "CWE-287",
        "pattern": r"\b(?:onFlashLoan|executeOperation|receiveFlashLoan|uniswapV3FlashCallback)\s*\(",
        "note": "Require initiator == address(this) and the expected pool.",
        "requires": [r"\b(?:onFlashLoan|executeOperation|receiveFlashLoan|uniswapV3FlashCallback)\b"],
        "absent": [r"initiator\s*==|msg\.sender\s*==|onlyPool|require\s*\(\s*_?initiator"],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-rounding-before-mul",
        "title": "Division before multiplication (precision loss)",
        "severity": "MEDIUM", "cwe": "CWE-682",
        "pattern": r"\b\w+\s*/\s*\w+\s*\*",
        "note": "Reorder or use mulDiv with an explicit rounding direction.",
        "requires": [r"\b(?:shares|assets|amount|price|fee)\b"],
        "absent": [r"mulDiv|Rounding\."],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-unchecked-balance-math",
        "title": "Unchecked arithmetic around balances",
        "severity": "MEDIUM", "cwe": "CWE-190",
        "pattern": r"\bunchecked\s*\{",
        "note": "Only safe when an invariant bounds the operands; document it.",
        "requires": [r"\bunchecked\s*\{"],
        "absent": [],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-erc20-return-ignored",
        "title": "ERC-20 transfer return value ignored",
        "severity": "LOW", "cwe": "CWE-252",
        "pattern": r"\bIERC20\([^)]*\)\.transfer(?:From)?\s*\(",
        "note": "Use SafeERC20 or check the boolean; non-standard tokens return false.",
        "requires": [r"\bIERC20\("], "absent": [r"SafeERC20|safeTransfer"],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-timestamp-randomness",
        "title": "Block attributes used as randomness",
        "severity": "MEDIUM", "cwe": "CWE-330",
        "pattern": r"\b(?:block\.timestamp|blockhash|prevrandao)\b[^;]*(?:%|keccak256)",
        "note": "Validator-influenceable; use a commit-reveal or VRF.",
        "requires": [r"\b(?:block\.timestamp|blockhash|prevrandao)\b"],
        "absent": [r"VRF|commitReveal|commit_reveal"],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-selldestruct",
        "title": "selfdestruct present",
        "severity": "HIGH", "cwe": "CWE-284",
        "pattern": r"\bselfdestruct\s*\(",
        "note": "Removes code and can force-send ETH; confirm access control and intent.",
        "requires": [r"\bselfdestruct\s*\("], "absent": [], "unless": r"^\s*//",
    },
    {
        "id": "sol-health-before-transfer",
        "title": "Health check before the collateral transfer",
        "severity": "LOW", "cwe": "CWE-696",
        "pattern": r"\bfunction\s+(?:liquidate|withdraw|borrow)\w*\s*\(",
        "note": "Re-check health after the state change; a 1-wei action can create bad debt.",
        "requires": [r"\b(?:health|ltv|liquidationThreshold)\b"],
        "absent": [r"_checkHealth|healthAfter|validateHealth"],
        "unless": r"^\s*//",
    },
    {
        "id": "sol-oracle-decimal-mix",
        "title": "Price feed decimals mixed with token decimals",
        "severity": "LOW", "cwe": "CWE-681",
        "pattern": r"\b(?:1e8|10\s*\*\*\s*8|1e18|10\s*\*\*\s*18)\b",
        "note": "Normalise the feed decimals and the token decimals explicitly.",
        "requires": [r"\b(?:price|oracle|getPrice)\b"],
        "absent": [r"decimals\(\)|1e8\s*\*\*|10\s*\*\*\s*decimals"],
        "unless": r"^\s*//",
    },
]


# ---------------------------------------------------------------------------
# IO helpers
# ---------------------------------------------------------------------------


def _ensure_dirs():
    os.makedirs(OUT_DIR, exist_ok=True)
    os.makedirs(SKILL_DIR, exist_ok=True)


def _write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def _write_jsonl(path, records):
    with open(path, "w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")


def _read_jsonl(path):
    out = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    except OSError:
        pass
    return out


# ---------------------------------------------------------------------------
# Skills
# ---------------------------------------------------------------------------

def _slug(cls):
    return cls.replace("_", "-")


def _render_skill(cls, count, refs):
    g = di.CLASS_GUIDE.get(cls, {})
    title = g.get("title", cls)
    lines = [
        f"# {title}",
        "",
        f"**Class:** `{cls}`  ",
        f"**2025-2026 corpus:** {count} incident(s)  ",
        "**Status:** distilled from public incident metadata; no upstream code is vendored.",
        "",
        "## Objective",
        "",
        g.get("objective", "Prove the class is reachable and has a fund/authorization impact."),
        "",
        "## Where it lives",
        "",
        g.get("surfaces", "Fund-moving and authorization paths."),
        "",
        "## Source-review signals",
        "",
    ]
    for s in g.get("signals", []):
        lines.append(f"- {s}")
    lines += [
        "",
        "## Proof plan (Foundry fork)",
        "",
        g.get("proof", "Fork the deployment, perform the minimal sequence, assert the impact."),
        "",
        "## On-chain signals to check first",
        "",
        "- Proxy/admin/implementation slots; owner and pending-owner.",
        "- Oracle source, heartbeat, decimals and fallback.",
        "- Token transfer semantics (fee-on-transfer, rebasing, return value).",
        "- Pause/liquidation/keeper roles and the timelock.",
        "",
        "## False positives",
        "",
        g.get("false_positives", "The path is guarded or the value is bounded."),
        "",
        "## Remediation",
        "",
        g.get("remediation", "Enforce the invariant on-chain and add a regression test."),
        "",
        "## Corpus references (metadata only)",
        "",
        "| Date | Source | Protocol / path | Link |",
        "|---|---|---|---|",
    ]
    for r in refs:
        proto = (r.get("protocol") or "").replace("|", "/")
        path = (r.get("source_path") or "").replace("|", "/")
        lines.append(
            f"| {r.get('date','')} | {r.get('source','')} | {proto} `{path}` | "
            f"[source]({r.get('source_url','')}) |")
    lines += [
        "",
        "> The table is provenance only. Read the linked write-up/PoC upstream; "
        "do not paste it into this repository (licence varies).",
        "",
    ]
    return "\n".join(lines)


def write_skills(records, stats=None):
    _ensure_dirs()
    counts = Counter()
    for r in records:
        for c in r.get("classes") or []:
            counts[c] += 1
    stats = stats or di.aggregate(records)
    index = ["# DeFi incident skills (2025-2026)", "",
             "Distilled playbooks generated from public incident metadata. "
             "They are **not** auto-loaded; open the one that matches the "
             "target's surface.", "",
             "| Class | Incidents | Skill |", "|---|---|---|"]
    written = 0
    for cls in di.CLASS_ORDER:
        n = counts.get(cls, 0)
        if n == 0:
            continue
        refs = di.records_for_class(records, cls, limit=5)
        d = os.path.join(SKILL_DIR, _slug(cls))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as fh:
            fh.write(_render_skill(cls, n, refs))
        index.append(f"| `{cls}` | {n} | [{_slug(cls)}]({_slug(cls)}/SKILL.md) |")
        written += 1
    index += ["", f"Total incidents: **{len(records)}**  ",
              f"Classes: **{written}**  ",
              "Sources: see `knowledge/defi_training/SOURCES.md`.", ""]
    field_skill = os.path.join(SKILL_DIR, "offchain-auth", "SKILL.md")
    if os.path.isfile(field_skill):
        index += [
            "## Field lessons",
            "",
            "Hand-authored checklists distilled from authorized engagements "
            "(not part of the incident corpus):",
            "",
            "- [offchain-auth](offchain-auth/SKILL.md) - client-supplied "
            "digest/signature replay, unauthenticated control/fork APIs, "
            "public-JS RPC key exposure and Origin bypass, REST/WS auth parity "
            "and object query-parameter BOLA.",
            "",
        ]
    with open(os.path.join(SKILL_DIR, "README.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(index))
    return written


# ---------------------------------------------------------------------------
# Sources / README
# ---------------------------------------------------------------------------

def write_sources(repos):
    _ensure_dirs()
    rows = []
    for name, repo, lic in (
        ("DeFiHackLabs", "Zero-Defense-Labs/DeFiHackLabs", "NOASSERTION"),
        ("DeFi-Security-Incident", "kismp123/DeFi-Security-Incident", "NOASSERTION"),
        ("learn-evm-attacks", "BenBktech/learn-evm-attacks", "MIT"),
    ):
        d = os.path.join(repos, name)
        commit = di._commit(d) if os.path.isdir(d) else None
        rows.append((name, repo, lic, (commit or "not-cloned")[:12]))
    lines = [
        "# Sources and licence status",
        "",
        "The corpus is **metadata-only**. No upstream Solidity or Markdown is",
        "vendored in this repository. Facts extracted: date, protocol, chain,",
        "loss, class labels, source path, commit and URL.",
        "",
        "| Corpus | Repository | Licence | Commit |",
        "|---|---|---|---|",
    ]
    for name, repo, lic, commit in rows:
        lines.append(f"| {name} | [{repo}](https://github.com/{repo}) | {lic} | `{commit}` |")
    lines += [
        "",
        "## Why metadata only",
        "",
        "- `Zero-Defense-Labs/DeFiHackLabs` declares **no licence**. Do not copy",
        "  its PoCs into this repository; use the path/URL in a finding.",
        "- `kismp123/DeFi-Security-Incident` declares **no licence**. Do not copy",
        "  its write-ups; the table/root-cause field is treated as a short fact.",
        "- `BenBktech/learn-evm-attacks` is **MIT**; its entries are still kept as",
        "  metadata for a uniform schema. If you reuse its code, keep the MIT",
        "  notice and the upstream `LICENSE`.",
        "",
        "## Refresh",
        "",
        "```bash",
        "git -C /tmp/opencode/defi_training/repos/DeFiHackLabs pull --ff-only",
        "python3 defi_training.py ingest --repos /tmp/opencode/defi_training/repos",
        "python3 defi_training.py verify",
        "```",
        "",
        "Keep the raw clones **outside** the harness (the default path is",
        "`/tmp/opencode/defi_training/repos`).",
        "",
    ]
    with open(os.path.join(OUT_DIR, "SOURCES.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def write_readme(stats):
    _ensure_dirs()
    lines = [
        "# DeFi training corpus (2025-2026)",
        "",
        f"**{stats['total']} incidents** · "
        f"{len(stats['by_class'])} classes · "
        f"{len(stats['by_source'])} sources",
        "",
        "| Source | Incidents |",
        "|---|---|",
    ]
    for k, v in stats["by_source"].items():
        lines.append(f"| {k} | {v} |")
    lines += ["", "| Class | Incidents |", "|---|---|"]
    for k, v in list(stats["by_class"].items())[:20]:
        lines.append(f"| `{k}` | {v} |")
    lines += [
        "",
        "## Files",
        "",
        "- `incidents.jsonl` - one metadata record per incident.",
        "- `stats.json` - counts by class/source/year/chain.",
        "- `solidity_rules.json` - rules derived for `src_audit.py`.",
        "- `SOURCES.md` - attribution and licence status.",
        "",
        "## Use",
        "",
        "1. `python3 defi_training.py stats` - see the current distribution.",
        "2. Open `skills/defi/<class>/SKILL.md` for the matching surface.",
        "3. Run `python3 src_audit.py <target> --include .sol` for the source pass.",
        "4. Confirm on a fork; the corpus is a hypothesis source, not proof.",
        "",
    ]
    with open(os.path.join(OUT_DIR, "README.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_ingest(args):
    _ensure_dirs()
    records = di.load_all(args.repos, args.since, args.until)
    stats = di.aggregate(records)
    _write_jsonl(os.path.join(OUT_DIR, "incidents.jsonl"), records)
    _write_json(os.path.join(OUT_DIR, "stats.json"), stats)
    _write_json(os.path.join(OUT_DIR, "solidity_rules.json"), SOLIDITY_RULES)
    write_sources(args.repos)
    write_readme(stats)
    nskills = write_skills(records, stats)
    print(f"[ok] {len(records)} incidents ({args.since}-{args.until}) "
          f"-> {os.path.relpath(OUT_DIR, HERE)}")
    for k, v in list(stats["by_class"].items())[:12]:
        print(f"     {v:4d}  {k}")
    print(f"[ok] {nskills} skills -> {os.path.relpath(SKILL_DIR, HERE)}")
    print(f"[ok] {len(SOLIDITY_RULES)} solidity rules -> "
          f"knowledge/defi_training/solidity_rules.json")
    return 0


def cmd_stats(args):
    records = _read_jsonl(os.path.join(OUT_DIR, "incidents.jsonl"))
    if not records:
        print("no corpus yet; run: python3 defi_training.py ingest", file=sys.stderr)
        return 2
    stats = di.aggregate(records)
    print(f"total: {stats['total']}  multi-class: {stats['multi_class']}")
    print("by year:  " + ", ".join(f"{k}={v}" for k, v in stats["by_year"].items()))
    print("by source:" + ", ".join(f" {k}={v}" for k, v in stats["by_source"].items()))
    print("by class:")
    for k, v in stats["by_class"].items():
        print(f"  {v:4d}  {k}")
    print("top chains: " + ", ".join(f"{k}={v}" for k, v in list(stats["by_chain"].items())[:10]))
    return 0


def cmd_skills(args):
    records = _read_jsonl(os.path.join(OUT_DIR, "incidents.jsonl"))
    if not records:
        print("no corpus yet; run ingest first", file=sys.stderr)
        return 2
    n = write_skills(records)
    print(f"[ok] wrote {n} skills to skills/defi/")
    return 0


def _py_rule_block():
    out = ["    # ── Derived from the 2025-2026 incident corpus ───────────────────────"]
    for r in SOLIDITY_RULES:
        req = " , ".join(f"r\"{x}\"" for x in r.get("requires", []))
        ab = " , ".join(f"r\"{x}\"" for x in r.get("absent", []))
        parts = [
            f'    _rule("{r["id"]}",\n',
            f'          "{r["title"]}", "{r["severity"]}", "{r["cwe"]}",\n',
            f'          (".sol",), r"{r["pattern"]}",\n',
            f'          "{r["note"]}",\n',
        ]
        if req:
            parts.append(f'          requires=(r"{r["requires"][0]}"'
                         + "".join(f', r"{x}"' for x in r["requires"][1:]) + "),\n")
        if ab:
            parts.append(f'          absent=(r"{r["absent"][0]}"'
                         + "".join(f', r"{x}"' for x in r["absent"][1:]) + "),\n")
        if r.get("unless"):
            parts.append(f'          unless=r"{r["unless"]}"),\n')
        else:
            parts.append("          ),\n")
        out.append("".join(parts))
    return "".join(out)


def cmd_rules(args):
    _ensure_dirs()
    _write_json(os.path.join(OUT_DIR, "solidity_rules.json"), SOLIDITY_RULES)
    print(f"[ok] {len(SOLIDITY_RULES)} rules -> knowledge/defi_training/solidity_rules.json")
    if args.print_src_audit:
        print("\n# paste into RULES in src_audit.py:\n")
        print(_py_rule_block())
    return 0


def cmd_verify(args):
    errors = []
    inc = _read_jsonl(os.path.join(OUT_DIR, "incidents.jsonl"))
    if not inc:
        errors.append("incidents.jsonl missing/empty")
    for r in inc:
        if r.get("year") not in (2025, 2026):
            errors.append(f"year out of range: {r.get('id')} {r.get('year')}")
        if not r.get("source") or not r.get("source_path"):
            errors.append(f"missing provenance: {r.get('id')}")
        if not r.get("classes"):
            errors.append(f"missing classes: {r.get('id')}")
        if any(k in r for k in ("code", "source_code", "content")):
            errors.append(f"code/content field present: {r.get('id')}")
    if inc:
        stats = di.aggregate(inc)
        if stats["total"] != len(inc):
            errors.append("stats total mismatch")
    for cls in ("reentrancy", "access-control", "oracle-price-manipulation",
                "flashloan", "rounding-precision"):
        p = os.path.join(SKILL_DIR, _slug(cls), "SKILL.md")
        if not os.path.isfile(p):
            errors.append(f"missing skill: {cls}")
    # src_audit must know the new ids
    try:
        audit = open(os.path.join(HERE, "src_audit.py"), encoding="utf-8").read()
    except OSError:
        audit = ""
    for r in SOLIDITY_RULES:
        if r["id"] not in audit:
            errors.append(f"src_audit missing rule: {r['id']}")
    if errors:
        print("FAIL")
        for e in errors:
            print(" -", e)
        return 1
    print(f"PASS: {len(inc)} incidents, "
          f"{len(set(c for r in inc for c in r['classes']))} classes, "
          f"{len(SOLIDITY_RULES)} rules, 2025-2026 only")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ingest 2025-2026 DeFi incidents")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("ingest", help="parse repos and generate corpus + skills")
    p.add_argument("--repos", default=DEFAULT_REPOS)
    p.add_argument("--since", type=int, default=2025)
    p.add_argument("--until", type=int, default=2026)
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("stats", help="print corpus statistics")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("skills", help="regenerate skills from incidents.jsonl")
    p.set_defaults(func=cmd_skills)

    p = sub.add_parser("rules", help="write the derived solidity rules")
    p.add_argument("--print-src-audit", action="store_true",
                   help="print a ready-to-paste _rule block")
    p.set_defaults(func=cmd_rules)

    p = sub.add_parser("verify", help="check the corpus/skills/rules")
    p.set_defaults(func=cmd_verify)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
