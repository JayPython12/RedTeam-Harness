#!/usr/bin/env python3
"""noise.py - per-engagement false-positive suppression.

A fingerprint is suppressed only when a human says so. The harness can then
load the profile and drop known non-findings across runs, without silently
forgetting new ones.

Usage:
  python3 noise.py --profile noise.json --suppress F-1234abcd --reason "SPA catch-all"
  python3 noise.py --profile noise.json --list
  python3 noise.py --profile noise.json --filter findings.json -o clean.json
"""
import argparse
import json
import os
from datetime import datetime, timezone


class NoiseProfile:
    def __init__(self, path=None):
        self.path = path
        self.suppressed = {}
        if path and os.path.exists(path):
            try:
                data = json.load(open(path))
                self.suppressed = data.get("suppressed") or {}
            except Exception:  # noqa: BLE001
                self.suppressed = {}

    def suppress(self, fingerprint, reason="", title=""):
        if not fingerprint:
            raise ValueError("fingerprint is required")
        self.suppressed[str(fingerprint)] = {
            "reason": reason,
            "title": title,
            "at": datetime.now(timezone.utc).isoformat(),
        }
        return self.suppressed[str(fingerprint)]

    def is_suppressed(self, finding):
        fp = str(finding.get("fingerprint") or "")
        return bool(fp) and fp in self.suppressed

    def filter(self, findings):
        kept, dropped = [], []
        for f in findings:
            if self.is_suppressed(f):
                dropped.append(f)
            else:
                kept.append(f)
        return kept, dropped

    def save(self):
        if not self.path:
            return None
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.path, "w") as fh:
            json.dump({"suppressed": self.suppressed}, fh, indent=2)
        return self.path

    def summary(self):
        return {"suppressed": len(self.suppressed)}


def main():
    ap = argparse.ArgumentParser(description="Manage a noise-suppression profile")
    ap.add_argument("--profile", required=True)
    ap.add_argument("--suppress", nargs="+", help="fingerprint(s) to suppress")
    ap.add_argument("--reason", default="")
    ap.add_argument("--title", default="")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--filter", help="findings JSON to filter")
    ap.add_argument("-o", "--output", help="filtered findings JSON")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    prof = NoiseProfile(args.profile)
    if args.suppress:
        for fp in args.suppress:
            prof.suppress(fp, args.reason, args.title)
        prof.save()
        print(f"[ok] suppressed {len(args.suppress)} fingerprint(s)")
    if args.list:
        if args.json:
            print(json.dumps(prof.suppressed, indent=2))
        else:
            for fp, meta in prof.suppressed.items():
                print(f"{fp}  {meta.get('title', '')}  {meta.get('reason', '')}")
    if args.filter:
        data = json.load(open(args.filter))
        findings = data if isinstance(data, list) else data.get("findings", [])
        kept, dropped = prof.filter(findings)
        if args.output:
            with open(args.output, "w") as fh:
                json.dump(kept, fh, indent=2)
        print(f"[ok] kept {len(kept)}, suppressed {len(dropped)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
