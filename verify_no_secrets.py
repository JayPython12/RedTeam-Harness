#!/usr/bin/env python3
"""Fail if tracked files contain likely live secrets.

High-signal token shapes only, so ordinary words like "password" do not fail
the gate. Documentation/test fixtures are skipped by default, but examples and
lab evidence are scanned; use --all to include the test fixtures too, and
gitleaks (if installed) for full-history scanning.
"""
import re
import subprocess
import sys
from pathlib import Path

PATTERNS = [
    ("private-key", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-live-key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
]

# Files that are clearly synthetic or documentation, skipped by default.
SKIP_DIRS = {"docs", "eval", "engagements", "cases", "output"}
SKIP_FILES = {"examples/identities.json"}
SKIP_PREFIXES = ("verify_",)
SECRET_NAMES = re.compile(
    r"(^|/)(\.env(\..*)?|id_rsa|id_ed25519|credentials\.json|"
    r"service-account[^/]*\.json|[^/]+\.(pem|key|p12|pfx))$", re.I)
TEXT_MAX = 2 * 1024 * 1024


def tracked_files():
    try:
        raw = subprocess.check_output(["git", "ls-files", "-z"],
                                       stderr=subprocess.DEVNULL)
        return [Path(p) for p in raw.decode().split("\0") if p]
    except Exception:  # noqa: BLE001
        return [p for p in Path(".").rglob("*")
                if p.is_file() and ".git" not in p.parts]


def skipped(path, scan_all):
    text = path.as_posix()
    if text in SKIP_FILES:
        return True
    if scan_all:
        return False
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    return path.name.startswith(SKIP_PREFIXES)


def read_text(path):
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > TEXT_MAX or b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")


def main():
    scan_all = "--all" in sys.argv[1:]
    findings = []
    names = []
    scanned = 0
    for path in tracked_files():
        if skipped(path, scan_all):
            continue
        scanned += 1
        if SECRET_NAMES.search(path.as_posix()):
            names.append(path.as_posix())
        text = read_text(path)
        if text is None:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, pattern in PATTERNS:
                if pattern.search(line):
                    findings.append((path.as_posix(), lineno, label))
    for path, lineno, label in findings:
        print(f"[SECRET] {path}:{lineno}: {label}")
    for path in names:
        print(f"[SECRET] {path}: secret-like filename")
    if findings or names:
        print(f"\nRESULT: FAIL ({len(findings) + len(names)} potential secret(s))")
        return 1
    print(f"RESULT: ALL PASS ({scanned} tracked files scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
