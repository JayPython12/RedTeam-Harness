#!/usr/bin/env python3
"""Append-only, hash-chained action audit log.

Every line is a JSON event.  Each event carries ``prev_hash`` and ``hash`` so
tampering with an earlier record is detectable.  Parameters are hashed rather
than stored, and free-form results/metadata are redacted and truncated.

This is intentionally independent of the case ledger: the case ledger proves a
finding, while the audit log proves what the harness did, in what order, under
which scope/risk approval.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

try:  # POSIX only; the lock is best-effort on other platforms.
    import fcntl
except Exception:  # pragma: no cover
    fcntl = None

_SECRET_KEY = re.compile(
    r"(?i)(token|secret|password|passwd|pass|authorization|cookie|api[_-]?key|"
    r"private[_-]?key|credential|session|otp|pin|pan|cvv)")
_SECRET_QUERY = re.compile(
    r"(?i)([?&](?:token|secret|password|passwd|api[_-]?key|key|code|otp)=)[^&#\s]+")
_STATE = {
    "path": None,
    "run_id": None,
    "prev_hash": "0" * 64,
    "seq": 0,
    "lock": threading.Lock(),
}


class AuditError(Exception):
    """Raised when the audit log cannot be configured or verified."""


def _now():
    return datetime.now(timezone.utc).isoformat()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _redact_text(value):
    text = str(value or "")
    text = _SECRET_QUERY.sub(r"\1[redacted]", text)
    text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[redacted]", text)
    return text


def _safe(value, depth=0):
    if depth > 4:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if _SECRET_KEY.search(str(key)):
                out[str(key)] = "[redacted]"
            else:
                out[str(key)] = _safe(item, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_safe(item, depth + 1) for item in list(value)[:10]]
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    text = _redact_text(value)
    return text[:500] + ("..." if len(text) > 500 else "")


def _safe_target(target):
    text = _redact_text(target)
    return text[:1000]


def _hash_event(event_without_hash, prev_hash):
    payload = prev_hash + _canonical(event_without_hash)
    return hashlib.sha256(payload.encode()).hexdigest()


def configure(path, run_id=None):
    """Open/create an audit log and load its hash-chain state."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = "0" * 64
    seq = 0
    if path.exists() and path.stat().st_size:
        last = None
        with path.open() as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    last = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise AuditError(f"audit log is not valid JSONL: {exc}") from exc
        with path.open("rb") as fh:
            fh.seek(-1, 2)
            if fh.read(1) != b"\n":
                with path.open("a") as out:
                    out.write("\n")
        if not isinstance(last, dict) or not last.get("hash") or "seq" not in last:
            raise AuditError("audit log has no usable hash-chain state")
        prev_hash = last["hash"]
        seq = int(last["seq"]) + 1
    _STATE.update({
        "path": path,
        "run_id": run_id or f"run-{uuid.uuid4().hex[:12]}",
        "prev_hash": prev_hash,
        "seq": seq,
    })
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def enabled():
    return _STATE["path"] is not None


def record(action, tool="", target="", method="", risk="", scope_decision="",
           approval="", status="", duration_ms=None, params=None, result=None,
           error="", metadata=None):
    """Append one event and return it (or None when auditing is disabled)."""
    path = _STATE["path"]
    if path is None:
        return None
    with _STATE["lock"]:
        event = {
            "version": 1,
            "ts": _now(),
            "run_id": _STATE["run_id"],
            "seq": _STATE["seq"],
            "action": str(action),
            "tool": str(tool),
            "target": _safe_target(target),
            "method": str(method),
            "risk": str(risk),
            "scope_decision": str(scope_decision),
            "approval": str(approval),
            "status": str(status),
            "duration_ms": duration_ms,
            "params_hash": (hashlib.sha256(_canonical(params).encode()).hexdigest()
                            if params is not None else None),
            "result": _safe(result),
            "error": _safe(error),
            "metadata": _safe(metadata or {}),
            "prev_hash": _STATE["prev_hash"],
        }
        event["hash"] = _hash_event(event, _STATE["prev_hash"])
        line = json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"
        with path.open("a") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.write(line)
                fh.flush()
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        _STATE["prev_hash"] = event["hash"]
        _STATE["seq"] += 1
        return event


def verify(path):
    """Return (ok, reason, count) for a hash-chained JSONL audit log."""
    path = Path(path)
    if not path.is_file():
        return False, f"audit log missing: {path}", 0
    expected_prev = "0" * 64
    count = 0
    try:
        with path.open() as fh:
            for line_no, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    return False, f"line {line_no}: invalid JSON: {exc}", count
                if not isinstance(event, dict):
                    return False, f"line {line_no}: not an object", count
                stored = event.pop("hash", None)
                prev = event.get("prev_hash")
                if prev != expected_prev:
                    return False, f"line {line_no}: prev_hash mismatch", count
                expected = _hash_event(event, expected_prev)
                if stored != expected:
                    return False, f"line {line_no}: hash mismatch", count
                if event.get("seq") != count:
                    return False, f"line {line_no}: seq mismatch", count
                expected_prev = stored
                count += 1
    except OSError as exc:
        return False, f"audit log unreadable: {exc}", count
    return True, f"verified {count} event(s)", count


def summary(path):
    path = Path(path)
    if not path.is_file():
        raise AuditError(f"audit log missing: {path}")
    actions, statuses, risks, runs = {}, {}, {}, set()
    first_ts = last_ts = None
    count = 0
    with path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            count += 1
            actions[event.get("action", "")] = actions.get(event.get("action", ""), 0) + 1
            statuses[event.get("status", "")] = statuses.get(event.get("status", ""), 0) + 1
            risks[event.get("risk", "")] = risks.get(event.get("risk", ""), 0) + 1
            if event.get("run_id"):
                runs.add(event["run_id"])
            first_ts = first_ts or event.get("ts")
            last_ts = event.get("ts") or last_ts
    return {
        "path": str(path),
        "events": count,
        "runs": sorted(runs),
        "first_ts": first_ts,
        "last_ts": last_ts,
        "actions": actions,
        "statuses": statuses,
        "risks": risks,
    }


def _main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect or verify an audit log.")
    parser.add_argument("--path", required=True, help="audit JSONL file")
    parser.add_argument("--verify", action="store_true", help="verify the hash chain")
    parser.add_argument("--summary", action="store_true", help="summarise events")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    if not args.verify and not args.summary:
        parser.error("choose --verify and/or --summary")
    out = {}
    rc = 0
    if args.verify:
        ok, reason, count = verify(args.path)
        out["verify"] = {"ok": ok, "reason": reason, "count": count}
        rc = 0 if ok else 1
    if args.summary:
        try:
            out["summary"] = summary(args.path)
        except AuditError as exc:
            out["summary"] = {"error": str(exc)}
            rc = 1
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        if "verify" in out:
            v = out["verify"]
            print(f"[{'PASS' if v['ok'] else 'FAIL'}] {v['reason']}")
        if "summary" in out:
            s = out["summary"]
            if "error" in s:
                print(f"[!] {s['error']}")
            else:
                print(f"events={s['events']} runs={len(s['runs'])}")
                print(f"actions={s['actions']}")
                print(f"statuses={s['statuses']}")
                print(f"risks={s['risks']}")
    return rc


if __name__ == "__main__":
    sys.exit(_main())
