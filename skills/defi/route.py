#!/usr/bin/env python3
"""route.py - pick the DeFi incident skill(s) that match a task hint.

Reads the 2025-2026 corpus stats and the distilled class guide, scores the
hint against class keywords, and prints at most a few skills to open.

Usage:
  python3 skills/defi/route.py --hint "oracle manipulation in a lending vault"
  python3 skills/defi/route.py --hint "reentrancy via ERC777 hook" --limit 1
  python3 skills/defi/route.py --hint "signature replay permit" --json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from modules import defi_incidents as di  # noqa: E402

# Hand-authored field lessons (not part of the incident corpus).
FIELD_LESSONS = [
    ("offchain-auth", "skills/defi/offchain-auth/SKILL.md",
     re.compile(r"txdatahash|txdata|digest|eip.?712|signature|replay|"
                r"fork|threshold|rpc.?key|alchemy|infura|tenderly|"
                r"origin|user_address|bola|websocket|auth.?parity|"
                r"safe|perps|control.?api", re.I)),
]


def _field_lessons(hint):
    out = []
    for name, path, pat in FIELD_LESSONS:
        if pat.search(hint or "") and os.path.isfile(os.path.join(ROOT, path)):
            out.append({"name": name, "skill": path})
    return out


def _stats():
    path = os.path.join(ROOT, "knowledge", "defi_training", "stats.json")
    try:
        return json.load(open(path, encoding="utf-8"))
    except OSError:
        return {"by_class": {}}


def _tokens(text):
    return set(re.findall(r"[a-z0-9]{3,}", text.lower()))


def score(hint, stats):
    ht = _tokens(hint)
    by_class = stats.get("by_class", {})
    out = []
    for cls, guide in di.CLASS_GUIDE.items():
        text = " ".join([
            cls.replace("-", " "),
            guide.get("title", ""),
            guide.get("objective", ""),
            guide.get("surfaces", ""),
            " ".join(guide.get("signals", [])),
        ])
        ct = _tokens(text)
        # Also score the canonical regex patterns.
        pat_hits = 0
        for pat, mapped in di.CLASS_PATTERNS:
            if mapped == cls and re.search(pat, hint, re.I):
                pat_hits += 1
        overlap = len(ht & ct)
        if overlap == 0 and pat_hits == 0 and cls not in hint.lower():
            continue
        weight = by_class.get(cls, 0)
        # Small corpus counts still matter; cap the frequency term.
        freq = 1.0 + min(weight, 40) / 40.0
        s = (overlap * 2.0 + pat_hits * 3.0) * freq
        if s > 0:
            out.append((s, cls, weight))
    out.sort(key=lambda x: (-x[0], -x[2], x[1]))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Route a DeFi task hint")
    ap.add_argument("--hint", required=True)
    ap.add_argument("--limit", type=int, default=2)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    stats = _stats()
    ranked = score(args.hint, stats)[: max(1, args.limit)]
    lessons = _field_lessons(args.hint)
    if not ranked:
        fallback = ["business-logic", "access-control"]
        ranked = [(0.0, c, stats.get("by_class", {}).get(c, 0))
                  for c in fallback]
        if args.json:
            print(json.dumps({"fallback": True, "route": [
                {"class": c, "count": n,
                 "skill": f"skills/defi/{c}/SKILL.md"} for _, c, n in ranked
            ], "field_lessons": lessons}, indent=2))
        else:
            print("route: none-of-the-above; start with:")
            for _, c, n in ranked:
                print(f"  {c} ({n}) -> skills/defi/{c}/SKILL.md")
            for item in lessons:
                print(f"  field lesson: {item['name']} -> {item['skill']}")
        return 0

    if args.json:
        print(json.dumps({"fallback": False, "route": [
            {"class": c, "count": n, "score": round(s, 2),
             "skill": f"skills/defi/{c}/SKILL.md"} for s, c, n in ranked
        ], "field_lessons": lessons}, indent=2))
    else:
        print("route: " + ", ".join(f"{c} ({n})" for _, c, n in ranked))
        for _, c, n in ranked:
            print(f"  skills/defi/{c}/SKILL.md")
        for item in lessons:
            print(f"  field lesson: {item['name']} -> {item['skill']}")
        print("\nRead the linked write-ups upstream; confirm on a fork. The "
              "corpus is a hypothesis source, not proof.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
