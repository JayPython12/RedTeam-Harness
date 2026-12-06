#!/usr/bin/env python3
"""case_ledger.py - append-only hypothesis / evidence / verdict ledger.

The ledger is the source of truth for "what did we actually prove?" It is
deliberately smaller than a full case manager:

  * hypotheses are opened with a text, origin and revisit condition
  * evidence is copied into case/artifacts and stored with a SHA-256
  * verdicts are appended; the latest verdict for a hypothesis wins
  * `verify --report` blocks a report until every confirmed hypothesis has
    observation + reproduction + impact evidence

Only the engagement root is expected to write the ledger. Parallel lanes
should write artifacts and let the root append records.

Layout:

    case/
      ledger.jsonl          append-only JSON lines
      artifacts/            copied evidence files (hashed)
      evidence-validation.md  rendered by `render`

Usage:

    python3 case_ledger.py init case/
    python3 case_ledger.py hypothesis case/ --text "IDOR on /orders/{id}" \
        --origin model --revisit "need a second account"
    python3 case_ledger.py evidence case/ --hypothesis H-... \
        --role observation --file raw/response.txt --summary "200 with other user's order"
    python3 case_ledger.py evidence case/ --hypothesis H-... \
        --role reproduction --file raw/replay.sh
    python3 case_ledger.py evidence case/ --hypothesis H-... \
        --role impact --file raw/impact.txt
    python3 case_ledger.py evidence case/ --hypothesis H-... \
        --role reproduce --file raw/reproduce.sh
    python3 case_ledger.py verdict case/ --hypothesis H-... \
        --status confirmed --finding F-1234 --rationale "replayed from clean session"
    python3 case_ledger.py verify case/ --report --require-reproduce
    python3 case_ledger.py verify case/ --reproduce --reproduce-timeout 60
    python3 case_ledger.py render case/
    python3 case_ledger.py context case/
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROLES = ("observation", "reproduction", "impact", "supporting", "reproduce")
FINAL_STATUSES = ("confirmed", "disproved", "inconclusive", "deferred")
STATUSES = FINAL_STATUSES + ("provisional",)
REQUIRED_ROLES = ("observation", "reproduction", "impact")


def _now():
    return datetime.now(timezone.utc).isoformat()


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_name(name):
    text = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in str(name))
    return text[:80] or "artifact"


def _new_id(prefix, seed):
    return f"{prefix}-{uuid.uuid4().hex[:8]}-{_sha256_bytes(str(seed).encode())[:6]}"


class Case:
    """A single engagement case directory."""

    def __init__(self, root):
        self.root = Path(root)
        self.ledger_path = self.root / "ledger.jsonl"
        self.artifacts = self.root / "artifacts"

    # ---------------------------------------------------------------- setup
    def init(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.artifacts.mkdir(parents=True, exist_ok=True)
        if not self.ledger_path.exists():
            self.ledger_path.touch()
        return self

    # ---------------------------------------------------------------- ledger
    def _read(self):
        records, errors = [], []
        if not self.ledger_path.exists():
            return records, errors
        for lineno, line in enumerate(self.ledger_path.read_text().splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"line {lineno}: invalid JSON: {exc.msg}")
                continue
            if not isinstance(record, dict) or not record.get("type"):
                errors.append(f"line {lineno}: record needs a type")
                continue
            records.append(record)
        return records, errors

    def records(self):
        return self._read()[0]

    def append(self, record):
        self.init()
        out = dict(record)
        out.setdefault("created_at", _now())
        with open(self.ledger_path, "a") as fh:
            fh.write(json.dumps(out, sort_keys=True) + "\n")
        return out

    # -------------------------------------------------------------- commands
    def hypotheses(self):
        return [r for r in self.records()
                if r.get("type") == "hypothesis" and r.get("id")]

    def evidence_for(self, hypothesis):
        return [r for r in self.records()
                if r.get("type") == "evidence"
                and r.get("hypothesis") == hypothesis]

    def latest_verdicts(self):
        latest = {}
        for record in self.records():
            if record.get("type") != "verdict":
                continue
            hid = record.get("hypothesis")
            if hid:
                latest[hid] = record
        return latest

    def confirmed_findings(self):
        """Finding IDs covered by a latest confirmed verdict."""
        return {
            str(record.get("finding"))
            for record in self.latest_verdicts().values()
            if record.get("status") == "confirmed" and record.get("finding")
        }

    def hypothesis(self, text, origin="model", revisit=""):
        text = str(text or "").strip()
        if not text:
            raise ValueError("hypothesis text is required")
        hid = _new_id("H", text)
        self.append({
            "type": "hypothesis",
            "id": hid,
            "text": text,
            "origin": str(origin or "model")[:40],
            "revisit": str(revisit or "").strip()[:500],
            "status": "open",
        })
        return hid

    def evidence(self, hypothesis, role, file, summary=""):
        role = str(role or "").strip().lower()
        if role not in ROLES:
            raise ValueError(f"role must be one of: {', '.join(ROLES)}")
        known = {h["id"] for h in self.hypotheses()}
        if hypothesis not in known:
            raise ValueError(f"unknown hypothesis: {hypothesis}")
        source = Path(file)
        if not source.is_file():
            raise ValueError(f"evidence file not found: {file}")

        self.init()
        eid = _new_id("E", f"{hypothesis}:{source}:{_now()}")
        dest = self.artifacts / f"{eid}-{_safe_name(source.name)}"
        shutil.copy2(source, dest)
        record = {
            "type": "evidence",
            "id": eid,
            "hypothesis": hypothesis,
            "role": role,
            "path": str(dest.relative_to(self.root)),
            "sha256": _sha256_file(dest),
            "summary": str(summary or "").strip()[:500],
        }
        self.append(record)
        return record

    def verdict(self, hypothesis, status, rationale="", finding=""):
        status = str(status or "").strip().lower()
        if status not in STATUSES:
            raise ValueError(f"status must be one of: {', '.join(STATUSES)}")
        known = {h["id"] for h in self.hypotheses()}
        if hypothesis not in known:
            raise ValueError(f"unknown hypothesis: {hypothesis}")
        vid = _new_id("V", f"{hypothesis}:{status}:{_now()}")
        record = {
            "type": "verdict",
            "id": vid,
            "hypothesis": hypothesis,
            "status": status,
            "rationale": str(rationale or "").strip()[:1000],
            "finding": str(finding or "").strip()[:80],
        }
        self.append(record)
        return record

    def reproduce(self, timeout=60):
        """Run reproduce evidence for confirmed hypotheses.

        This is deliberately explicit (``verify --reproduce``) because it
        executes artifacts. It runs only ``reproduce`` role evidence and uses a
        wall-clock timeout. Results are returned; the ledger is not modified.
        """
        latest = self.latest_verdicts()
        results = []
        for hyp in self.hypotheses():
            verdict = latest.get(hyp["id"]) or {}
            if verdict.get("status") != "confirmed":
                continue
            artifacts = [e for e in self.evidence_for(hyp["id"])
                         if e.get("role") == "reproduce"]
            if not artifacts:
                results.append({
                    "hypothesis": hyp["id"],
                    "status": "missing",
                    "artifact": None,
                    "error": "no reproduce evidence record",
                })
                continue
            for record in artifacts:
                rel = record.get("path") or ""
                artifact = (self.root / rel).resolve()
                if not rel or not artifact.is_file():
                    results.append({
                        "hypothesis": hyp["id"],
                        "status": "missing",
                        "artifact": rel or None,
                        "error": "reproduce artifact missing",
                    })
                    continue
                if artifact.suffix.lower() == ".sh":
                    cmd = ["/bin/sh", str(artifact)]
                elif artifact.suffix.lower() == ".py":
                    cmd = [sys.executable, str(artifact)]
                elif os.access(artifact, os.X_OK):
                    cmd = [str(artifact)]
                else:
                    results.append({
                        "hypothesis": hyp["id"],
                        "status": "not-executable",
                        "artifact": rel,
                        "error": "artifact is not .sh/.py and has no execute bit",
                    })
                    continue
                started = time.monotonic()
                try:
                    proc = subprocess.run(
                        cmd, cwd=str(artifact.parent), capture_output=True,
                        text=True, timeout=timeout)
                    stdout = (proc.stdout or "")
                    stderr = (proc.stderr or "")
                    status = "ok" if proc.returncode == 0 else "failed"
                    results.append({
                        "hypothesis": hyp["id"],
                        "status": status,
                        "artifact": rel,
                        "returncode": proc.returncode,
                        "duration_ms": int((time.monotonic() - started) * 1000),
                        "stdout": stdout[-2000:],
                        "stderr": stderr[-2000:],
                        "output_sha256": _sha256_bytes((stdout + stderr).encode()),
                    })
                except subprocess.TimeoutExpired:
                    results.append({
                        "hypothesis": hyp["id"],
                        "status": "timeout",
                        "artifact": rel,
                        "duration_ms": int((time.monotonic() - started) * 1000),
                        "error": f"timed out after {timeout}s",
                    })
                except OSError as exc:
                    results.append({
                        "hypothesis": hyp["id"],
                        "status": "error",
                        "artifact": rel,
                        "error": str(exc)[:500],
                    })
        return results

    # -------------------------------------------------------------- validation
    def verify(self, report=False, require_reproduce=False):
        """Return (ok, errors, warnings). `report` enables the exit gate.

        ``require_reproduce`` additionally requires a ``reproduce`` evidence
        artifact for every confirmed hypothesis. The artifact is expected to be
        an executable ``reproduce.sh``/``reproduce.py`` (or a native executable)
        and is run only by the explicit ``--reproduce`` flag.
        """
        errors, warnings = [], []
        records, parse_errors = self._read()
        errors.extend(parse_errors)

        hypotheses = {h["id"]: h for h in records
                      if h.get("type") == "hypothesis" and h.get("id")}
        if not hypotheses:
            warnings.append("no hypotheses recorded")

        seen_ids = set()
        for record in records:
            rid = record.get("id")
            if rid:
                if rid in seen_ids:
                    errors.append(f"duplicate record id: {rid}")
                seen_ids.add(rid)
            kind = record.get("type")
            if kind == "evidence":
                hid = record.get("hypothesis")
                if hid not in hypotheses:
                    errors.append(f"evidence {rid} references unknown hypothesis {hid}")
                if record.get("role") not in ROLES:
                    errors.append(f"evidence {rid} has invalid role {record.get('role')!r}")
                rel = record.get("path") or ""
                artifact = self.root / rel
                if not rel or not artifact.is_file():
                    errors.append(f"evidence {rid} artifact missing: {rel}")
                else:
                    actual = _sha256_file(artifact)
                    if actual != record.get("sha256"):
                        errors.append(f"evidence {rid} hash mismatch")
            elif kind == "verdict":
                hid = record.get("hypothesis")
                if hid not in hypotheses:
                    errors.append(f"verdict {rid} references unknown hypothesis {hid}")
                if record.get("status") not in STATUSES:
                    errors.append(f"verdict {rid} has invalid status {record.get('status')!r}")
            elif kind != "hypothesis":
                warnings.append(f"unknown record type: {kind}")

        latest = self.latest_verdicts()
        for hid, hyp in sorted(hypotheses.items()):
            verdict = latest.get(hid)
            if not verdict:
                if report:
                    warnings.append(f"{hid} has no verdict (open/deferred)")
                continue
            status = verdict.get("status")
            if report and status == "provisional":
                errors.append(f"{hid} is still provisional")
            if status == "confirmed":
                roles = {e.get("role") for e in self.evidence_for(hid)}
                missing = [role for role in REQUIRED_ROLES if role not in roles]
                if missing:
                    errors.append(f"{hid} confirmed but missing evidence: {', '.join(missing)}")
                if require_reproduce and not any(
                        e.get("role") == "reproduce" for e in self.evidence_for(hid)):
                    errors.append(
                        f"{hid} confirmed but missing executable reproduce evidence")
                if report and not verdict.get("finding"):
                    warnings.append(f"{hid} confirmed without a finding id")

        return (not errors), errors, warnings

    # -------------------------------------------------------------- rendering
    def render(self):
        records = self.records()
        hypotheses = [r for r in records if r.get("type") == "hypothesis"]
        latest = self.latest_verdicts()
        evidence = [r for r in records if r.get("type") == "evidence"]

        lines = ["# Case Evidence Validation", "",
                 f"> Generated: {_now()}", ""]

        confirmed = [h for h in hypotheses
                     if (latest.get(h["id"]) or {}).get("status") == "confirmed"]
        lines += ["## Confirmed findings", ""]
        if not confirmed:
            lines += ["No confirmed hypotheses.", ""]
        else:
            lines += ["| Hypothesis | Finding | Observation | Reproduction | Impact | Executable replay |",
                      "|---|---|---|---|---|---|"]
            for hyp in confirmed:
                roles = {e.get("role") for e in self.evidence_for(hyp["id"])}
                verdict = latest.get(hyp["id"]) or {}
                mark = lambda role: "yes" if role in roles else "**missing**"
                lines.append(f"| {hyp.get('text', '')} | {verdict.get('finding') or '-'} "
                             f"| {mark('observation')} | {mark('reproduction')} "
                             f"| {mark('impact')} | {mark('reproduce')} |")
            lines.append("")

        open_rows = []
        for hyp in hypotheses:
            verdict = latest.get(hyp["id"])
            status = (verdict or {}).get("status", "open")
            if status == "confirmed":
                continue
            open_rows.append((hyp, status, verdict))
        lines += ["## Open / deferred hypotheses", ""]
        if not open_rows:
            lines += ["None.", ""]
        else:
            lines += ["| Hypothesis | Status | Revisit | Rationale |",
                      "|---|---|---|---|"]
            for hyp, status, verdict in open_rows:
                lines.append(f"| {hyp.get('text', '')} | {status} "
                             f"| {hyp.get('revisit') or '-'} "
                             f"| {(verdict or {}).get('rationale') or '-'} |")
            lines.append("")

        lines += ["## Evidence", ""]
        if not evidence:
            lines += ["No evidence recorded.", ""]
        else:
            lines += ["| ID | Hypothesis | Role | Artifact | SHA-256 |",
                      "|---|---|---|---|---|"]
            for item in evidence:
                lines.append(f"| {item.get('id')} | {item.get('hypothesis')} "
                             f"| {item.get('role')} | `{item.get('path')}` "
                             f"| `{str(item.get('sha256') or '')[:16]}...` |")
            lines.append("")

        ok, errors, warnings = self.verify(report=True)
        lines += ["## Integrity", "",
                  f"**Report gate:** {'PASS' if ok else 'FAIL'}", ""]
        if errors:
            lines += ["Errors:", ""] + [f"- {item}" for item in errors] + [""]
        if warnings:
            lines += ["Warnings:", ""] + [f"- {item}" for item in warnings] + [""]
        if not errors and not warnings:
            lines += ["No integrity issues.", ""]

        text = "\n".join(lines)
        self.init()
        (self.root / "evidence-validation.md").write_text(text)
        return text

    def context(self):
        latest = self.latest_verdicts()
        counts = {}
        for hyp in self.hypotheses():
            status = (latest.get(hyp["id"]) or {}).get("status", "open")
            counts[status] = counts.get(status, 0) + 1
        ok, errors, warnings = self.verify(report=True)
        status = ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "empty"
        lines = [f"Case: {self.root}",
                 f"Status: {status}",
                 f"Report gate: {'PASS' if ok else 'FAIL'}"]
        if errors:
            lines.append("Errors: " + "; ".join(errors[:5]))
        if warnings:
            lines.append("Warnings: " + "; ".join(warnings[:5]))
        return "\n".join(lines)


# --------------------------------------------------------------------- CLI
def _print_verify(ok, errors, warnings):
    print(f"[{'PASS' if ok else 'FAIL'}] case ledger")
    for item in errors:
        print(f"  [ERROR] {item}")
    for item in warnings:
        print(f"  [WARN]  {item}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Append-only case ledger")
    sub = parser.add_subparsers(dest="cmd")

    p = sub.add_parser("init", help="create case/ledger.jsonl and case/artifacts/")
    p.add_argument("case")

    p = sub.add_parser("hypothesis", help="open a hypothesis")
    p.add_argument("case")
    p.add_argument("--text", required=True)
    p.add_argument("--origin", default="model", choices=["model", "skill", "skill-modified"])
    p.add_argument("--revisit", default="")

    p = sub.add_parser("evidence", help="copy and hash an evidence artifact")
    p.add_argument("case")
    p.add_argument("--hypothesis", required=True)
    p.add_argument("--role", required=True, choices=list(ROLES))
    p.add_argument("--file", required=True)
    p.add_argument("--summary", default="")

    p = sub.add_parser("verdict", help="append a verdict")
    p.add_argument("case")
    p.add_argument("--hypothesis", required=True)
    p.add_argument("--status", required=True, choices=list(STATUSES))
    p.add_argument("--rationale", default="")
    p.add_argument("--finding", default="")

    p = sub.add_parser("verify", help="check integrity; --report enables the exit gate")
    p.add_argument("case")
    p.add_argument("--report", action="store_true")
    p.add_argument("--require-reproduce", action="store_true",
                   help="require a reproduce evidence artifact per confirmed hypothesis")
    p.add_argument("--reproduce", action="store_true",
                   help="run reproduce evidence for confirmed hypotheses")
    p.add_argument("--reproduce-timeout", type=float, default=60,
                   help="wall-clock timeout per reproduce script (default 60s)")
    p.add_argument("--json", action="store_true", help="machine-readable output")

    p = sub.add_parser("render", help="write case/evidence-validation.md")
    p.add_argument("case")

    p = sub.add_parser("context", help="print a short blackboard summary")
    p.add_argument("case")

    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 2

    case = Case(args.case)
    try:
        if args.cmd == "init":
            case.init()
            print(f"[ok] initialized {case.root}")
            return 0
        if args.cmd == "hypothesis":
            hid = case.hypothesis(args.text, args.origin, args.revisit)
            print(hid)
            return 0
        if args.cmd == "evidence":
            record = case.evidence(args.hypothesis, args.role, args.file, args.summary)
            print(f"{record['id']} {record['path']} {record['sha256']}")
            return 0
        if args.cmd == "verdict":
            record = case.verdict(args.hypothesis, args.status,
                                  args.rationale, args.finding)
            print(record["id"])
            return 0
        if args.cmd == "verify":
            require = args.require_reproduce or args.reproduce
            ok, errors, warnings = case.verify(
                report=args.report, require_reproduce=require)
            runs = case.reproduce(args.reproduce_timeout) if args.reproduce else []
            if args.json:
                print(json.dumps({
                    "ok": ok,
                    "errors": errors,
                    "warnings": warnings,
                    "reproduce": runs,
                }, indent=2, sort_keys=True))
            else:
                _print_verify(ok, errors, warnings)
                for run in runs:
                    print(f"[{run['status'].upper()}] {run.get('hypothesis')} "
                          f"{run.get('artifact') or '(no artifact)'}")
                    if run.get("error"):
                        print(f"  {run['error']}")
                    if run.get("stdout"):
                        print("  stdout: " + run["stdout"].replace("\n", "\n          ")[:1200])
                    if run.get("stderr"):
                        print("  stderr: " + run["stderr"].replace("\n", "\n          ")[:1200])
            rc = 0 if ok else 1
            if runs and any(run.get("status") != "ok" for run in runs):
                rc = 1
            return rc
        if args.cmd == "render":
            case.render()
            print(case.root / "evidence-validation.md")
            return 0
        if args.cmd == "context":
            print(case.context())
            return 0
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
