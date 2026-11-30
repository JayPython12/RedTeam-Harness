#!/usr/bin/env python3
"""coverage.py - request/endpoint coverage ledger.

Records every request the harness sends (through the scope guard) and marks
paths that produced a finding. The result answers two questions:

  * what has already been tested?
  * which discovered routes still have no coverage?

Entries are keyed by ``METHOD /path``. Query parameter names are kept on the
entry, but values are not, so the ledger never stores secrets.

Usage from code:
    cov = Coverage("output/coverage.json", engagement="acme")
    scope.install_guard(sc, limiter, coverage=cov)
    ...
    cov.mark_findings(all_findings)
    cov.save()
"""
import json
import os
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlparse


def _now():
    return datetime.now(timezone.utc).isoformat()


class Coverage:
    def __init__(self, path=None, engagement=""):
        self.path = path
        self.engagement = engagement
        self.entries = {}
        if path and os.path.exists(path):
            try:
                data = json.load(open(path))
                self.entries = data.get("entries") or {}
                self.engagement = self.engagement or data.get("engagement", "")
            except Exception:  # noqa: BLE001
                self.entries = {}

    @staticmethod
    def _key(method, url):
        parsed = urlparse(url if "://" in str(url) else "http://" + str(url))
        return f"{(method or 'GET').upper()} {parsed.path or '/'}"

    def record(self, method, url, module="", status="tested"):
        if not str(url).startswith(("http://", "https://")):
            return
        parsed = urlparse(url)
        key = self._key(method, url)
        entry = self.entries.get(key)
        if entry is None:
            entry = {
                "method": (method or "GET").upper(),
                "path": parsed.path or "/",
                "status": status,
                "count": 0,
                "modules": [],
                "params": [],
                "first_seen": _now(),
                "last_seen": _now(),
            }
            self.entries[key] = entry
        entry["count"] += 1
        entry["last_seen"] = _now()
        if module and module not in entry["modules"]:
            entry["modules"].append(module)
        params = set(entry.get("params") or [])
        params.update(k for k, _v in parse_qsl(parsed.query, keep_blank_values=True))
        entry["params"] = sorted(params)[:30]
        if status == "vulnerable":
            entry["status"] = "vulnerable"
        return entry

    def mark_findings(self, findings):
        for f in findings:
            request = f.get("request") or {}
            url = request.get("url") or f.get("url")
            method = request.get("method") or f.get("method") or "GET"
            if url:
                self.record(method, url, f.get("module", ""), status="vulnerable")

    def gaps(self, routes):
        """Routes (from routes.json) that have no ledger entry yet."""
        out = []
        for route in routes or []:
            method = (route.get("method") or "GET").upper()
            path = route.get("path") or "/"
            if f"{method} {path}" not in self.entries:
                out.append({"method": method, "path": path,
                            "params": route.get("params") or []})
        return out

    def summary(self):
        counts = {"tested": 0, "vulnerable": 0}
        for entry in self.entries.values():
            counts[entry["status"]] = counts.get(entry["status"], 0) + 1
        return {"paths": len(self.entries), **counts}

    def save(self):
        if not self.path:
            return None
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        payload = {
            "engagement": self.engagement,
            "updated": _now(),
            "summary": self.summary(),
            "entries": dict(sorted(self.entries.items())),
        }
        with open(self.path, "w") as fh:
            json.dump(payload, fh, indent=2)
        return self.path


def _main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Inspect a coverage ledger")
    ap.add_argument("--coverage", required=True, help="coverage.json")
    ap.add_argument("--routes", help="routes.json from discover_http.py")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    cov = Coverage(args.coverage)
    gaps = []
    if args.routes:
        data = json.load(open(args.routes))
        gaps = cov.gaps(data.get("routes") or [])
    out = {"summary": cov.summary(), "gaps": gaps}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"paths={out['summary']['paths']} "
              f"vulnerable={out['summary'].get('vulnerable', 0)} "
              f"gaps={len(gaps)}")
        for g in gaps[:50]:
            print(f"  uncovered: {g['method']} {g['path']}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(_main())
