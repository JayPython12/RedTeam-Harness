#!/usr/bin/env python3
"""route.py - pick one or two RedCat skills/checklists from a task hint.

Deterministic, stdlib only. It never loads the full library: it reads
`selected.tsv` and returns the best matching rows with local paths.

Usage:
    python3 skills/redcat/route.py --hint "GraphQL BOLA on mutations"
    python3 skills/redcat/route.py --hint "SSRF to cloud metadata" --json
    python3 skills/redcat/route.py --hint "password reset ATO" --limit 1
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
TSV = ROOT / "selected.tsv"
ALLOWED = {"copied", "reference"}


def _tokens(text):
    return set(re.findall(r"[a-z0-9][a-z0-9+_.-]*", str(text).lower()))


def _load():
    with open(TSV, newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def _score(row, hint, hint_tokens):
    score = 0
    for trigger in str(row.get("triggers") or "").split(","):
        trigger = trigger.strip().lower()
        if not trigger:
            continue
        if trigger in hint:
            score += 5
            continue
        words = _tokens(trigger)
        if words and words <= hint_tokens:
            score += 3
    for word in _tokens(f"{row.get('slug', '')} {row.get('title', '')}"):
        if word in hint_tokens:
            score += 2
    for module in str(row.get("module") or "").split(","):
        if module.strip() and module.strip() in hint_tokens:
            score += 2
    for word in _tokens(row.get("source_skill", "")):
        if word in hint_tokens:
            score += 1
    return score


def _exists(rel):
    return rel and rel != "-" and (REPO / rel).is_file()


def route(hint, limit=2):
    hint = str(hint or "").lower()
    hint_tokens = _tokens(hint)
    rows = []
    for row in _load():
        if row.get("adoption") not in ALLOWED:
            continue
        score = _score(row, hint, hint_tokens)
        if score <= 0:
            continue
        rows.append({**row, "score": score})
    rows.sort(key=lambda r: (-r["score"], r["slug"]))
    return rows[:max(1, int(limit or 2))]


def _print(rows):
    if not rows:
        print("route: none-of-the-above")
        print("  fallback: skills/redcat/checklists/reporting.md")
        print("  fallback: docs/methodology-sources.md")
        return
    for i, row in enumerate(rows, 1):
        print(f"{i}. {row['slug']} ({row['adoption']}, {row['license']}) "
              f"score={row['score']}")
        print(f"   modules: {row.get('module') or '-'}")
        if _exists(row.get("local_path")):
            print(f"   skill: {row['local_path']}")
        if _exists(row.get("checklist")):
            print(f"   checklist: {row['checklist']}")
        print(f"   source: {row.get('source_url') or '-'}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Route a task hint to a curated RedCat skill/checklist.")
    parser.add_argument("--hint", required=True, help="task text or keywords")
    parser.add_argument("--limit", type=int, default=2, help="max results (default 2)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    rows = route(args.hint, args.limit)
    if args.json:
        out = []
        for row in rows:
            out.append({
                "slug": row["slug"],
                "title": row["title"],
                "adoption": row["adoption"],
                "license": row["license"],
                "module": row["module"],
                "local_path": row["local_path"] if _exists(row["local_path"]) else None,
                "checklist": row["checklist"] if _exists(row["checklist"]) else None,
                "source_url": row["source_url"],
                "score": row["score"],
            })
        print(json.dumps(out, indent=2))
    else:
        _print(rows)
    return 0 if rows else 2


if __name__ == "__main__":
    sys.exit(main())
