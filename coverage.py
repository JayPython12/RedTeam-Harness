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

import corpus


VALID_OUTCOMES = ("no_issue_found", "ruled_out", "not_applicable",
                  "needs_follow_up")
EVIDENCE_REQUIRED = {"ruled_out", "not_applicable", "needs_follow_up"}


def _now():
    return datetime.now(timezone.utc).isoformat()


class Coverage:
    def __init__(self, path=None, engagement=""):
        self.path = path
        self.engagement = engagement
        self.entries = {}
        self.outcomes = {}
        if path and os.path.exists(path):
            try:
                data = json.load(open(path))
                self.entries = data.get("entries") or {}
                self.outcomes = data.get("outcomes") or {}
                self.engagement = self.engagement or data.get("engagement", "")
            except Exception:  # noqa: BLE001
                self.entries = {}
                self.outcomes = {}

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
                "origin": f"{parsed.scheme}://{parsed.netloc}",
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
            if not url:
                continue
            # INFO findings are inventory (reachable/protected paths, redirects),
            # not evidence of a vulnerability. Counting them as vulnerable
            # inflated the summary (e.g. forty 401 API paths).
            severity = str(f.get("severity") or "").upper()
            status = "tested" if severity == "INFO" else "vulnerable"
            self.record(method, url, f.get("module", ""), status=status)

    def record_outcome(self, surface, risk_area, outcome, evidence="", module=""):
        """Record an evidence-backed outcome for a surface/risk pair."""
        surface = str(surface or "").strip()
        risk_area = str(risk_area or "").strip()
        outcome = str(outcome or "").strip().lower().replace("-", "_").replace(" ", "_")
        if not surface:
            raise ValueError("surface is required")
        if not risk_area:
            raise ValueError("risk_area is required")
        if outcome not in VALID_OUTCOMES:
            raise ValueError(f"invalid outcome: {outcome!r}; "
                             f"use {', '.join(VALID_OUTCOMES)}")
        if outcome in EVIDENCE_REQUIRED and not str(evidence or "").strip():
            raise ValueError(f"evidence is required for outcome {outcome!r}")
        key = f"{surface.lower()}::{risk_area.lower()}"
        entry = {
            "surface": surface,
            "risk_area": risk_area,
            "outcome": outcome,
            "evidence": str(evidence or "")[:600],
            "module": module,
            "updated": _now(),
        }
        self.outcomes[key] = entry
        return entry

    def load_outcomes(self, path):
        data = json.load(open(path))
        rows = data.get("outcomes") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise ValueError("outcomes file must contain a list or {'outcomes': [...]}")
        count = 0
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                raise ValueError(f"outcome {index}: must be an object")
            try:
                self.record_outcome(row.get("surface"), row.get("risk_area"),
                                    row.get("outcome"), row.get("evidence", ""),
                                    row.get("module", "manual"))
            except ValueError as exc:
                raise ValueError(f"outcome {index}: {exc}") from exc
            count += 1
        return count

    def outcome_summary(self):
        counts = {outcome: 0 for outcome in VALID_OUTCOMES}
        for entry in self.outcomes.values():
            outcome = entry.get("outcome")
            counts[outcome] = counts.get(outcome, 0) + 1
        return counts

    def render_outcome_section(self):
        lines = ["## Coverage Outcomes", "",
                 "> Negative-space evidence: what was tested and ruled out, "
                 "what did not apply, and what still needs follow-up.", ""]
        if self.outcomes:
            lines += ["| Surface | Risk area | Outcome | Evidence |",
                      "|---|---|---|---|"]
            for entry in sorted(self.outcomes.values(),
                                key=lambda e: (e.get("surface", ""),
                                               e.get("risk_area", ""))):
                evidence = (entry.get("evidence") or "-").replace("|", "\\|")
                lines.append(f"| `{entry['surface']}` | {entry['risk_area']} | "
                             f"{entry['outcome']} | {evidence[:180]} |")
        else:
            lines.append("No coverage outcomes were recorded.")
        counts = self.outcome_summary()
        lines += ["", f"**Outcome summary:** " +
                  ", ".join(f"{k}={v}" for k, v in counts.items()) + ".", ""]
        stats = self.summary()
        lines += [f"**Request coverage:** {stats['paths']} paths, "
                  f"{stats.get('vulnerable', 0)} vulnerable.", ""]
        return "\n".join(lines)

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

    def transactions(self, findings=None):
        """Build corpus transactions from the ledger and known findings."""
        out = []
        for key, entry in self.entries.items():
            origin = entry.get("origin") or ""
            url = f"{origin}{entry.get('path') or '/'}"
            out.append({
                "id": key,
                "source": "coverage",
                "request": {"method": entry.get("method") or "GET",
                            "url": url},
            })
        for finding in findings or []:
            request = dict(finding.get("request") or {})
            url = request.get("url") or finding.get("url")
            if not url:
                continue
            request["method"] = (request.get("method")
                                 or finding.get("method") or "GET").upper()
            request["url"] = url
            out.append({
                "id": finding.get("id") or finding.get("fingerprint") or "",
                "source": finding.get("module") or "finding",
                "identity": (request.get("identity")
                             or finding.get("identity")),
                "request": request,
            })
        return out

    def corpus_view(self, discovered=None, findings=None):
        """Corpus inventory plus discovered-but-never-requested endpoints."""
        transactions = self.transactions(findings=findings)
        view = {
            "transactions": len(transactions),
            "inventory": corpus.inventory(transactions),
            "untested_endpoints": [],
        }
        if discovered:
            view["untested_endpoints"] = corpus.untested_endpoints(
                transactions, discovered)
        return view

    @staticmethod
    def render_corpus_section(view):
        lines = ["## Corpus Coverage", ""]
        if not view:
            return "\n".join(lines + ["_Not computed._"])
        inventory = view.get("inventory") or {}
        untested = view.get("untested_endpoints") or []
        lines += [
            f"**Transactions analyzed:** {view.get('transactions', 0)}",
            f"**Discovered but never requested:** {len(untested)}",
            "",
        ]
        if untested:
            lines += ["> Endpoints observed during crawl/JS discovery with no "
                      "recorded request. These are untested surface, not "
                      "negative results.", ""]
            lines += [f"- `{item}`" for item in untested[:40]]
            if len(untested) > 40:
                lines.append(f"- ... and {len(untested) - 40} more")
            lines.append("")

        cross_objects = inventory.get("cross_role_objects") or {}
        cross_functions = inventory.get("cross_role_functions") or {}
        lines.append(f"**Cross-role objects:** {len(cross_objects)} · "
                     f"**cross-role functions:** {len(cross_functions)}")
        lines.append("")
        if cross_objects:
            lines += ["| Object | Roles |", "|---|---|"]
            for name, roles in sorted(cross_objects.items())[:25]:
                lines.append(f"| `{name}` | {', '.join(roles)} |")
            lines.append("")
        if cross_functions:
            lines += ["| Function | Roles |", "|---|---|"]
            for name, roles in sorted(cross_functions.items())[:25]:
                lines.append(f"| `{name}` | {', '.join(roles)} |")
            lines.append("")
        if not cross_objects and not cross_functions and not untested:
            lines += ["No cross-role inventory or untested endpoints to "
                      "report.", ""]
        return "\n".join(lines).rstrip()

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
            "outcome_summary": self.outcome_summary(),
            "outcomes": dict(sorted(self.outcomes.items())),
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
    out = {"summary": cov.summary(), "outcomes": cov.outcome_summary(),
           "gaps": gaps}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"paths={out['summary']['paths']} "
              f"vulnerable={out['summary'].get('vulnerable', 0)} "
              f"outcomes={out['outcomes']} gaps={len(gaps)}")
        for g in gaps[:50]:
            print(f"  uncovered: {g['method']} {g['path']}")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(_main())
