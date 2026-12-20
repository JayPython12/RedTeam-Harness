#!/usr/bin/env python3
"""evidence.py - facts, traffic-bound findings, and fail-closed proof gates.

Adapted from the finding-evidence discipline: exploration facts are separate
from findings, every proof is bound to an exact captured HTTP exchange, report
quotes must be verbatim from the bound proof/verification response, and goal
proof fails closed unless the evidence is verified in the same ledger.

Layout under an evidence directory (default ``evidence/``):

  facts.jsonl              append-only exploration facts (negative results too)
  findings.json            findings with bindings + report + evidence_version
  snapshots/<sha256>.json  exact request/response snapshots (content-addressed)
  proofs.jsonl             append-only goal proofs

Traffic input is a HAR file (including ``--dump-requests`` output). Snapshot
ids are the SHA-256 of the stored canonical snapshot bytes; a missing or
modified snapshot fails verification.

Everything stored from target/tool output is untrusted data, never instructions.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROLES = ("baseline", "proof", "verification", "supporting")
SOURCES = ("target_response", "tool_output", "third_party_intel",
           "operator_input", "inference")
CONFIDENCES = ("observed", "inferred")
SEVERITIES = ("critical", "high", "medium", "low")
TRIAGE_STATUSES = ("open", "false_positive", "duplicate", "ignored")
PROOF_ROLES = {"proof", "verification"}


class EvidenceError(Exception):
    """Raised for invalid evidence, stale versions, or missing proof."""


class EvidenceConflict(EvidenceError):
    """Raised when evidence_version no longer matches a finding."""


def _now():
    return datetime.now(timezone.utc).isoformat()


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def _sha256(data: bytes):
    return hashlib.sha256(data).hexdigest()


def _norm_ws(text):
    return " ".join(str(text or "").split())


def _new_id(prefix, seed):
    return f"{prefix}-{uuid.uuid4().hex[:8]}-{_sha256(str(seed).encode())[:6]}"


def _validate_quote(evidence):
    if not isinstance(evidence, str):
        raise EvidenceError("evidence must be a verbatim string")
    text = evidence.strip()
    if len(text) < 12:
        raise EvidenceError("evidence quote must be at least 12 characters")
    if len(evidence.splitlines()) > 20:
        raise EvidenceError("evidence quote must be at most 20 lines")
    return evidence


def _har_body(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True)


class EvidenceLedger:
    def __init__(self, root="evidence"):
        self.root = Path(root)
        self.facts_path = self.root / "facts.jsonl"
        self.findings_path = self.root / "findings.json"
        self.proofs_path = self.root / "proofs.jsonl"
        self.snapshots = self.root / "snapshots"

    # --------------------------------------------------------------- storage
    def init(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.snapshots.mkdir(parents=True, exist_ok=True)
        if not self.facts_path.exists():
            self.facts_path.touch()
        if not self.proofs_path.exists():
            self.proofs_path.touch()
        if not self.findings_path.exists():
            self.findings_path.write_text(json.dumps({}, indent=2))
        return self

    def _read_jsonl(self, path):
        records = []
        if not path.exists():
            return records
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise EvidenceError(f"{path}:{lineno}: invalid JSON: {exc}")
        return records

    def _append_jsonl(self, path, record):
        self.init()
        with open(path, "a") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def facts(self):
        return self._read_jsonl(self.facts_path)

    def _load_findings(self):
        self.init()
        try:
            data = json.loads(self.findings_path.read_text() or "{}")
        except json.JSONDecodeError as exc:
            raise EvidenceError(f"findings.json invalid: {exc}")
        if not isinstance(data, dict):
            raise EvidenceError("findings.json must be an object")
        return data

    def _save_findings(self, data):
        self.init()
        tmp = self.findings_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
        os.replace(tmp, self.findings_path)

    def _finding(self, finding_id):
        findings = self._load_findings()
        finding = findings.get(str(finding_id))
        if not finding:
            raise EvidenceError(f"unknown finding: {finding_id}")
        return findings, finding

    # --------------------------------------------------------------- traffic
    def put_snapshot(self, snapshot):
        self.init()
        body = _canonical(snapshot)
        sid = _sha256(body)
        path = self.snapshots / f"{sid}.json"
        if not path.exists():
            path.write_bytes(body)
        return sid

    def import_har(self, path):
        try:
            data = json.loads(Path(path).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise EvidenceError(f"cannot read HAR {path}: {exc}")
        entries = ((data.get("log") or {}).get("entries")
                   if isinstance(data, dict) else data)
        if not isinstance(entries, list):
            raise EvidenceError("HAR has no entries list")
        ids = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            url = str(req.get("url") or "")
            if not url:
                continue
            snapshot = {
                "method": str(req.get("method") or "GET").upper(),
                "url": url,
                "host": (urlparse(url).hostname or "").lower(),
                "request": {
                    "headers": {str(h.get("name", "")).lower(): str(h.get("value", ""))
                                for h in (req.get("headers") or [])
                                if isinstance(h, dict)},
                    "body": ((req.get("postData") or {}).get("text") or ""),
                },
                "response": {
                    "status": resp.get("status"),
                    "headers": {str(h.get("name", "")).lower(): str(h.get("value", ""))
                                for h in (resp.get("headers") or [])
                                if isinstance(h, dict)},
                    "body": _har_body((resp.get("content") or {}).get("text")),
                },
                "captured_at": entry.get("startedDateTime") or "",
                "source": "har",
            }
            ids.append(self.put_snapshot(snapshot))
        return ids

    def get_traffic(self, traffic_id):
        path = self.snapshots / f"{traffic_id}.json"
        if not path.is_file():
            raise EvidenceError(f"unknown traffic snapshot: {traffic_id}")
        body = path.read_bytes()
        if _sha256(body) != traffic_id:
            raise EvidenceError(f"traffic snapshot hash mismatch: {traffic_id}")
        try:
            snapshot = json.loads(body)
        except json.JSONDecodeError as exc:
            raise EvidenceError(f"snapshot invalid JSON: {exc}")
        return {"id": traffic_id, "sha256": traffic_id, "snapshot": snapshot}

    def _snapshot_quote_text(self, snapshot):
        resp = snapshot.get("response") or {}
        req = snapshot.get("request") or {}
        return _norm_ws(resp.get("body") or "") + "\n" + _norm_ws(req.get("body") or "")

    # ----------------------------------------------------------------- facts
    def record_fact(self, kind, detail, source="target_response",
                    confidence="observed", evidence="", traffic_id="",
                    asset_host="", tags=None):
        source = str(source or "").strip().lower()
        confidence = str(confidence or "").strip().lower()
        if source not in SOURCES:
            raise EvidenceError(f"source must be one of: {', '.join(SOURCES)}")
        if confidence not in CONFIDENCES:
            raise EvidenceError(
                f"confidence must be one of: {', '.join(CONFIDENCES)}")
        if evidence:
            _validate_quote(evidence)
        traffic = None
        if traffic_id:
            traffic = self.get_traffic(traffic_id)
            if evidence and _norm_ws(evidence) not in \
                    self._snapshot_quote_text(traffic["snapshot"]):
                raise EvidenceError(
                    "fact evidence is not present in the referenced traffic")
        if source == "operator_input":
            provenance = "operator_input"
        elif source in ("target_response", "tool_output") and traffic_id:
            provenance = "recorded_activity"
        else:
            provenance = "unverified"
        if confidence == "observed" and provenance == "unverified":
            confidence = "inferred"
        record = {
            "type": "fact",
            "id": _new_id("FACT", f"{kind}:{detail}:{_now()}"),
            "kind": str(kind or "observation"),
            "detail": str(detail or "")[:2000],
            "source": source,
            "confidence": confidence,
            "provenance": provenance,
            "provenance_activity_id": traffic_id or None,
            "evidence": str(evidence or "")[:4000],
            "asset_host": str(asset_host or "").lower(),
            "tags": list(tags or []),
            "untrusted": True,
            "created_at": _now(),
        }
        return self._append_jsonl(self.facts_path, record)

    def fact(self, fact_id):
        for record in self.facts():
            if record.get("id") == fact_id:
                return record
        raise EvidenceError(f"unknown fact: {fact_id}")

    # -------------------------------------------------------------- findings
    def report_finding(self, vulnclass, name, severity, summary,
                       host="", evidence="", traffic_refs=None,
                       counterevidence="", confidence_rationale="",
                       asset_ids=None, source="tool"):
        if str(source or "").lower() == "third_party_intel":
            raise EvidenceError("third_party_intel cannot be reported as a finding")
        severity = str(severity or "").strip().lower()
        if severity not in SEVERITIES:
            raise EvidenceError(
                f"severity must be one of: {', '.join(SEVERITIES)}")
        if evidence:
            _validate_quote(evidence)
        fid = _new_id("FND", f"{vulnclass}:{name}:{host}:{summary[:80]}:{_now()}")
        finding = {
            "id": fid,
            "type": "finding",
            "vulnclass": str(vulnclass or ""),
            "name": str(name or ""),
            "severity": severity,
            "summary": str(summary or "")[:4000],
            "host": str(host or "").lower(),
            "asset_ids": list(asset_ids or []),
            "source": str(source or "tool"),
            "evidence_hint": str(evidence or "")[:4000],
            "counterevidence": str(counterevidence or "")[:2000],
            "confidence_rationale": str(confidence_rationale or "")[:2000],
            "bindings": [],
            "evidence_version": 1,
            "report": None,
            "report_evidence_version": None,
            "triage_status": "open",
            "created_at": _now(),
        }
        findings = self._load_findings()
        findings[fid] = finding
        self._save_findings(findings)
        try:
            for ref in traffic_refs or []:
                if isinstance(ref, dict):
                    self.bind_finding_traffic(
                        fid, ref.get("traffic_id") or ref.get("id"),
                        ref.get("role") or "proof", ref.get("note") or "")
                else:
                    self.bind_finding_traffic(fid, ref, "proof", "")
        except Exception:
            # report_finding + initial bindings are atomic.
            findings = self._load_findings()
            findings.pop(fid, None)
            self._save_findings(findings)
            raise
        return self._load_findings()[fid]

    def finding(self, finding_id):
        return self._finding(finding_id)[1]

    def findings(self):
        return self._load_findings()

    def bind_finding_traffic(self, finding_id, traffic_id, role="proof", note=""):
        role = str(role or "").strip().lower()
        if role not in ROLES:
            raise EvidenceError(f"role must be one of: {', '.join(ROLES)}")
        findings, finding = self._finding(finding_id)
        traffic = self.get_traffic(traffic_id)
        snap = traffic["snapshot"]
        binding = {
            "traffic_id": traffic_id,
            "role": role,
            "note": str(note or "")[:500],
            "host": snap.get("host") or "",
            "url": snap.get("url") or "",
            "bound_at": _now(),
        }
        finding["bindings"].append(binding)
        finding["evidence_version"] = int(finding.get("evidence_version") or 1) + 1
        self._save_findings(findings)
        return {"finding": finding_id, "binding": binding,
                "evidence_version": finding["evidence_version"]}

    def get_finding_traffic(self, finding_id):
        finding = self.finding(finding_id)
        return {
            "finding": finding_id,
            "evidence_version": finding.get("evidence_version"),
            "report_evidence_version": finding.get("report_evidence_version"),
            "stale": bool(finding.get("report") is not None and
                          finding.get("report_evidence_version") !=
                          finding.get("evidence_version")),
            "bindings": list(finding.get("bindings") or []),
        }

    def update_finding_report(self, finding_id, evidence_quotes,
                              evidence_version, poe_level="",
                              verification="", impact="", remediation=""):
        findings, finding = self._finding(finding_id)
        current = int(finding.get("evidence_version") or 1)
        if evidence_version is None:
            raise EvidenceError("evidence_version is required")
        if int(evidence_version) != current:
            raise EvidenceConflict(
                f"stale evidence_version {evidence_version}; current={current}")
        quotes = [evidence_quotes] if isinstance(evidence_quotes, str) \
            else list(evidence_quotes or [])
        if not quotes:
            raise EvidenceError("evidence_quotes must contain at least one quote")
        proof_bindings = [b for b in finding.get("bindings") or []
                          if b.get("role") in PROOF_ROLES]
        if not proof_bindings:
            raise EvidenceError(
                "bind proof/verification traffic before updating the report")
        corpus = []
        for binding in proof_bindings:
            traffic = self.get_traffic(binding["traffic_id"])
            corpus.append(_norm_ws(
                (traffic["snapshot"].get("response") or {}).get("body") or ""))
        joined = "\n".join(corpus)
        for quote in quotes:
            if not isinstance(quote, str) or len(quote.strip()) < 2:
                raise EvidenceError("evidence_quotes contain an empty quote")
            if _norm_ws(quote) not in joined:
                raise EvidenceError(
                    "evidence_quote is not verbatim in bound proof/verification "
                    f"response: {quote[:120]!r}")
        finding["report"] = {
            "evidence_quotes": quotes,
            "poe_level": str(poe_level or ""),
            "verification": str(verification or ""),
            "impact": str(impact or ""),
            "remediation": str(remediation or ""),
            "updated_at": _now(),
        }
        finding["report_evidence_version"] = current
        self._save_findings(findings)
        return finding

    def set_triage(self, finding_id, status):
        status = str(status or "").strip().lower()
        if status not in TRIAGE_STATUSES:
            raise EvidenceError(
                f"triage status must be one of: {', '.join(TRIAGE_STATUSES)}")
        findings, finding = self._finding(finding_id)
        finding["triage_status"] = status
        finding["triaged_at"] = _now()
        self._save_findings(findings)
        return finding

    def verify_finding(self, finding_id):
        errors = []
        try:
            finding = self.finding(finding_id)
        except EvidenceError as exc:
            return False, [str(exc)]
        if finding.get("triage_status") in ("false_positive", "duplicate", "ignored"):
            errors.append(f"finding triage status is {finding['triage_status']}")
        proof_bindings = [b for b in finding.get("bindings") or []
                          if b.get("role") in PROOF_ROLES]
        if not proof_bindings:
            errors.append("finding has no bound proof/verification traffic")
        response_corpus = []
        host = str(finding.get("host") or "").lower()
        for binding in proof_bindings:
            try:
                traffic = self.get_traffic(binding.get("traffic_id"))
            except EvidenceError as exc:
                errors.append(str(exc))
                continue
            snap = traffic["snapshot"]
            snap_host = str(snap.get("host") or "").lower()
            if host and snap_host != host:
                errors.append(
                    f"proof traffic host {snap_host!r} does not match finding "
                    f"host {host!r}")
            response_corpus.append(_norm_ws(
                (snap.get("response") or {}).get("body") or ""))
        report = finding.get("report")
        if not report:
            errors.append("finding has no detailed report (update_finding_report)")
        else:
            if finding.get("report_evidence_version") != finding.get("evidence_version"):
                errors.append("finding report is stale (evidence_version changed)")
            joined = "\n".join(response_corpus)
            quotes = report.get("evidence_quotes") or []
            if not quotes:
                errors.append("report has no evidence_quotes")
            for quote in quotes:
                if _norm_ws(quote) not in joined:
                    errors.append(
                        "report evidence_quote is not in bound proof response: "
                        f"{str(quote)[:80]!r}")
        return (not errors), errors

    def verify_all(self):
        errors = {}
        for fid in sorted(self.findings()):
            ok, reasons = self.verify_finding(fid)
            if not ok:
                errors[fid] = reasons
        return (not errors), errors

    # ---------------------------------------------------------------- proof
    def prove_goal(self, goal_id, evidence_id, reason):
        reason = str(reason or "").strip()
        if not reason:
            raise EvidenceError("goal proof reason is required")
        if str(evidence_id).startswith("FACT-"):
            fact = self.fact(evidence_id)
            if fact.get("source") == "target_response":
                raise EvidenceError(
                    "target_response fact cannot prove a goal by itself")
            if fact.get("confidence") != "observed":
                raise EvidenceError("goal fact must have confidence=observed")
            if fact.get("provenance") not in ("recorded_activity",
                                              "operator_input"):
                raise EvidenceError(
                    "goal fact has no verified recorded provenance")
            kind = "fact"
        else:
            ok, errors = self.verify_finding(evidence_id)
            if not ok:
                raise EvidenceError(
                    "finding proof gate failed: " + "; ".join(errors))
            kind = "finding"
        record = {
            "type": "proof",
            "id": _new_id("PRF", f"{goal_id}:{evidence_id}:{_now()}"),
            "goal_id": str(goal_id),
            "evidence_id": str(evidence_id),
            "evidence_kind": kind,
            "reason": reason[:1000],
            "created_at": _now(),
        }
        return self._append_jsonl(self.proofs_path, record)

    def proofs(self):
        return self._read_jsonl(self.proofs_path)


def verify_traffic_evidence(findings, root="evidence"):
    """Report gate: every confirmed finding must have verified traffic proof."""
    errors = []
    try:
        ledger = EvidenceLedger(root)
        stored = ledger.findings()
    except EvidenceError as exc:
        return False, [f"cannot read evidence ledger {root}: {exc}"]
    by_name = {}
    for fid, item in stored.items():
        by_name.setdefault((item.get("name") or "", item.get("host") or ""),
                           fid)
    for finding in findings or []:
        if str(finding.get("confidence", "candidate")) != "confirmed":
            continue
        fid = finding.get("evidence_id")
        if not fid:
            url = str(finding.get("url") or
                      (finding.get("request") or {}).get("url") or "")
            host = (urlparse(url).hostname or "").lower()
            title = str(finding.get("title") or finding.get("name") or "")
            fid = by_name.get((title, host)) or by_name.get((str(finding.get("id") or ""), host))
        if not fid or fid not in stored:
            errors.append(
                f"confirmed finding {finding.get('id', '?')} has no evidence "
                "ledger finding")
            continue
        ok, reasons = ledger.verify_finding(fid)
        if not ok:
            errors.append(f"evidence proof failed for {fid}: " + "; ".join(reasons))
    return (not errors), errors


def _main(argv=None):
    ap = argparse.ArgumentParser(
        description="Traffic-bound fact/finding evidence ledger")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("import-har", help="store exact HAR exchanges as snapshots")
    p.add_argument("har")
    p.add_argument("--root", default="evidence")

    p = sub.add_parser("fact", help="record an exploration fact")
    p.add_argument("--root", default="evidence")
    p.add_argument("--kind", default="observation")
    p.add_argument("--detail", required=True)
    p.add_argument("--source", default="tool_output", choices=list(SOURCES))
    p.add_argument("--confidence", default="observed",
                   choices=list(CONFIDENCES))
    p.add_argument("--evidence", default="")
    p.add_argument("--traffic-id", default="")
    p.add_argument("--host", default="")

    p = sub.add_parser("finding", help="register a confirmed finding")
    p.add_argument("--root", default="evidence")
    p.add_argument("--vulnclass", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--severity", required=True, choices=list(SEVERITIES))
    p.add_argument("--summary", required=True)
    p.add_argument("--host", default="")
    p.add_argument("--evidence", default="")
    p.add_argument("--traffic-ref", action="append", default=[],
                   help="traffic_id to bind as proof (repeatable)")

    p = sub.add_parser("bind", help="bind traffic to a finding")
    p.add_argument("--root", default="evidence")
    p.add_argument("--finding", required=True)
    p.add_argument("--traffic-id", required=True)
    p.add_argument("--role", default="proof", choices=list(ROLES))
    p.add_argument("--note", default="")

    p = sub.add_parser("get", help="show bound traffic and evidence version")
    p.add_argument("--root", default="evidence")
    p.add_argument("--finding", required=True)

    p = sub.add_parser("update-report", help="write exact evidence quotes")
    p.add_argument("--root", default="evidence")
    p.add_argument("--finding", required=True)
    p.add_argument("--quote", action="append", required=True)
    p.add_argument("--evidence-version", type=int, required=True)
    p.add_argument("--poe-level", default="")
    p.add_argument("--verification", default="")
    p.add_argument("--impact", default="")
    p.add_argument("--remediation", default="")

    p = sub.add_parser("verify", help="verify one finding or the ledger")
    p.add_argument("--root", default="evidence")
    p.add_argument("--finding")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("triage", help="set finding triage status")
    p.add_argument("--root", default="evidence")
    p.add_argument("--finding", required=True)
    p.add_argument("--status", required=True, choices=list(TRIAGE_STATUSES))

    p = sub.add_parser("prove-goal", help="prove a goal from verified evidence")
    p.add_argument("--root", default="evidence")
    p.add_argument("--goal", required=True)
    p.add_argument("--evidence-id", required=True)
    p.add_argument("--reason", required=True)

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 2
    ledger = EvidenceLedger(args.root)
    try:
        if args.cmd == "import-har":
            ids = ledger.import_har(args.har)
            print(f"[ok] imported {len(ids)} traffic snapshot(s) -> "
                  f"{ledger.snapshots}")
            for sid in ids:
                print(sid)
            return 0
        if args.cmd == "fact":
            rec = ledger.record_fact(
                args.kind, args.detail, source=args.source,
                confidence=args.confidence, evidence=args.evidence,
                traffic_id=args.traffic_id, asset_host=args.host)
            print(rec["id"])
            return 0
        if args.cmd == "finding":
            refs = [{"traffic_id": ref, "role": "proof"}
                    for ref in (args.traffic_ref or [])]
            rec = ledger.report_finding(
                args.vulnclass, args.name, args.severity, args.summary,
                host=args.host, evidence=args.evidence, traffic_refs=refs)
            print(rec["id"])
            return 0
        if args.cmd == "bind":
            out = ledger.bind_finding_traffic(
                args.finding, args.traffic_id, args.role, args.note)
            print(json.dumps(out, indent=2, sort_keys=True))
            return 0
        if args.cmd == "get":
            print(json.dumps(ledger.get_finding_traffic(args.finding),
                             indent=2, sort_keys=True))
            return 0
        if args.cmd == "update-report":
            rec = ledger.update_finding_report(
                args.finding, args.quote, args.evidence_version,
                poe_level=args.poe_level, verification=args.verification,
                impact=args.impact, remediation=args.remediation)
            print(f"[ok] report updated for {rec['id']} "
                  f"evidence_version={rec['evidence_version']}")
            return 0
        if args.cmd == "verify":
            if args.finding:
                ok, errors = ledger.verify_finding(args.finding)
                payload = {"ok": ok, "finding": args.finding, "errors": errors}
            else:
                ok, errors = ledger.verify_all()
                payload = {"ok": ok, "errors": errors}
            if args.json:
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(f"[{'PASS' if ok else 'FAIL'}] evidence ledger")
                if args.finding:
                    for err in errors:
                        print(f"  - {err}")
                else:
                    for fid, reasons in errors.items():
                        for err in reasons:
                            print(f"  - {fid}: {err}")
            return 0 if ok else 1
        if args.cmd == "triage":
            ledger.set_triage(args.finding, args.status)
            print(f"[ok] {args.finding} -> {args.status}")
            return 0
        if args.cmd == "prove-goal":
            rec = ledger.prove_goal(args.goal, args.evidence_id, args.reason)
            print(rec["id"])
            return 0
    except EvidenceError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1 if isinstance(exc, EvidenceConflict) or "proof" in str(exc) else 2
    return 2


if __name__ == "__main__":
    sys.exit(_main())
