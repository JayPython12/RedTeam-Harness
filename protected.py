#!/usr/bin/env python3
"""Protected local paths and safe cleanup.

Some paths must survive cleanup and update scripts: case evidence, reports,
audit logs, identities, tokens, credentials, and the protection manifest
itself. This module is deliberately independent of the engagement scope: it
protects *local artifacts*, not target hosts.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

DEFAULT_PATTERNS = (
    "cases",
    "cases/*",
    "cases/**",
    "evidence",
    "evidence/*",
    "evidence/**",
    "findings",
    "findings/*",
    "findings/**",
    "reports",
    "reports/*",
    "reports/**",
    "output",
    "output/reports",
    "output/reports/*",
    "output/reports/**",
    "output/audit*.jsonl",
    "output/credentials*.json",
    "output/test_objects.json",
    "output/test_objects.csv",
    ".env",
    ".env.*",
    "identities*.json",
    "tokens*.json",
    "*credentials*.json",
    "*credentials*.jsonl",
    "*.pem",
    "*.key",
    "protected_paths.txt",
    "mission.stop",
)


class ProtectedPathError(Exception):
    """Raised when cleanup would touch a protected local artifact."""


def load_patterns(path=None):
    patterns = list(DEFAULT_PATTERNS)
    path = Path(path) if path else ROOT / "protected_paths.txt"
    if path.is_file():
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line)
    return patterns


def _candidates(path):
    path = Path(path).expanduser().resolve()
    candidates = [str(path), path.name]
    try:
        candidates.append(str(path.relative_to(ROOT)))
    except ValueError:
        pass
    return path, candidates


def is_protected(path, patterns=None):
    """Return True when path matches a protected file or directory pattern."""
    patterns = patterns or load_patterns()
    resolved, candidates = _candidates(path)
    for candidate in candidates:
        for pattern in patterns:
            if fnmatch.fnmatch(candidate, pattern):
                return True
            try:
                if Path(candidate).match(pattern):
                    return True
            except ValueError:
                pass
    # Protect a parent directory if it contains a protected path (e.g. output).
    if resolved.is_dir():
        for pattern in patterns:
            prefix = pattern.split("*", 1)[0].rstrip("/")
            if not prefix:
                continue
            target = (ROOT / prefix).resolve()
            try:
                target.relative_to(resolved)
                return True
            except ValueError:
                continue
    return False


def safe_unlink(path, force=False, confirm=False, recursive=False,
                patterns=None):
    """Delete a local path, refusing protected artifacts unless forced.

    ``force`` and ``confirm`` are both required for a protected path. A
    directory also requires ``recursive=True``.
    """
    path = Path(path).expanduser()
    if not path.exists() and not path.is_symlink():
        return {"path": str(path), "status": "missing"}
    protected = is_protected(path, patterns)
    if protected and not (force and confirm):
        raise ProtectedPathError(
            f"refusing to delete protected path: {path} "
            f"(use --force --confirm only after evidence review)")
    if path.is_dir() and not path.is_symlink():
        if not recursive:
            raise ProtectedPathError(
                f"refusing to delete directory without --recursive: {path}")
        shutil.rmtree(path)
    else:
        path.unlink()
    return {"path": str(path), "status": "deleted", "protected": protected}


def _main(argv=None):
    parser = argparse.ArgumentParser(
        description="Safely remove local harness artifacts.")
    parser.add_argument("--path", nargs="+", required=True,
                        help="file/directory path(s) to remove")
    parser.add_argument("--remove", action="store_true",
                        help="actually delete (default: dry run)")
    parser.add_argument("--recursive", action="store_true",
                        help="allow directory removal")
    parser.add_argument("--force", action="store_true",
                        help="allow protected paths (requires --confirm)")
    parser.add_argument("--confirm", action="store_true",
                        help="second confirmation for protected paths")
    parser.add_argument("--patterns", help="extra protected-paths manifest")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    patterns = load_patterns(args.patterns)
    out = []
    rc = 0
    for item in args.path:
        path = Path(item)
        protected = is_protected(path, patterns)
        record = {"path": str(path), "protected": protected}
        if not args.remove:
            record["status"] = "would-delete" if path.exists() else "missing"
        else:
            try:
                record.update(safe_unlink(
                    path, force=args.force, confirm=args.confirm,
                    recursive=args.recursive, patterns=patterns))
            except ProtectedPathError as exc:
                record["status"] = "refused"
                record["error"] = str(exc)
                rc = 1
        out.append(record)

    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        for rec in out:
            mark = "PROTECTED" if rec["protected"] else "ok"
            print(f"[{mark:9}] {rec['status']:12} {rec['path']}")
            if rec.get("error"):
                print(f"            {rec['error']}")
    return rc


if __name__ == "__main__":
    sys.exit(_main())
