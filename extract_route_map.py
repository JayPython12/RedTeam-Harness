#!/usr/bin/env python3
"""extract_route_map.py - extract routeMap / routeLink tables from JS chunks.

Scans downloaded JS files for `KEY:{name:"...",link:"/path"}` style objects
and writes route_map.json for build_perm_tree.py.

Usage:
  python3 extract_route_map.py recon/js recon/
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

ROUTE_RE = re.compile(r'([A-Z_][A-Z0-9_]*):\{name:"([^"]*)",link:"([^"]+)"')
QUOTED_RE = re.compile(
    r'["\']([A-Z_][A-Z0-9_]*)["\']:\{name:["\']([^"\']*)["\'],'
    r'link:["\']([^"\']+)["\']')


def _iter_js(jsdir, max_bytes=5_000_000):
    root = Path(jsdir)
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*.js")):
        try:
            if path.stat().st_size <= max_bytes:
                yield path
        except OSError:
            continue


def extract(jsdir, max_bytes=5_000_000):
    best, best_file = {}, None
    for path in _iter_js(jsdir, max_bytes=max_bytes):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        hits = ROUTE_RE.findall(text) + QUOTED_RE.findall(text)
        if len(hits) > len(best):
            best = {key: {"name": name, "link": link}
                    for key, name, link in hits}
            best_file = str(path)
    return best, best_file


def main(argv=None):
    ap = argparse.ArgumentParser(description="Extract routeMap from JS chunks")
    ap.add_argument("jsdir")
    ap.add_argument("outdir")
    ap.add_argument("--output", help="route_map.json path (default OUTDIR)")
    ap.add_argument("--max-bytes", type=int, default=5_000_000)
    args = ap.parse_args(argv)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    mapping, source = extract(args.jsdir, max_bytes=args.max_bytes)
    if not mapping:
        print("[!] no routeMap pattern found; widen the regex or grep manually")
        return 1
    out = Path(args.output) if args.output else outdir / "route_map.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(mapping, indent=2, ensure_ascii=False))
    print(f"[+] {len(mapping)} routes from "
          f"{os.path.basename(source or '')} -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
