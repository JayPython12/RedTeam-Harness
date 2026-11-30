#!/usr/bin/env python3
"""src_audit.py - source-assisted review for common high-impact sinks.

This is not a compiler or a taint tracker. It is a fast, deterministic pass
over a local codebase (plugin, theme, service) that flags the patterns most
likely to become exploitable, with file/line evidence for manual review.

Use it when you have source (WordPress plugin, open-source app, your own
service). It complements the dynamic harness: dynamic proves reachability,
source review explains why a sink is dangerous.

Usage:
  python3 src_audit.py ./wp-content/plugins/acme -o src_findings.json
  python3 src_audit.py ./src --include .php,.js,.py --json
"""
import argparse
import hashlib
import json
import os
import re
import sys


def _rule(rid, title, sev, cwe, exts, pattern, note=""):
    return {"id": rid, "title": title, "severity": sev, "cwe": cwe,
            "exts": exts, "pattern": re.compile(pattern, re.I), "note": note}


RULES = [
    # PHP / WordPress
    _rule("php-cmd", "PHP command execution with request input", "CRITICAL",
          "CWE-78", (".php",),
          r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-eval", "PHP eval() with request input", "CRITICAL", "CWE-95",
          (".php",), r"\beval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-unserialize", "PHP unserialize() with request input", "CRITICAL",
          "CWE-502", (".php",),
          r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-lfi", "PHP include/require with request input", "HIGH",
          "CWE-98", (".php",),
          r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-upload", "PHP upload keeps the client filename", "HIGH",
          "CWE-434", (".php",),
          r"move_uploaded_file\s*\([^,]+,\s*[^)]*\$_(?:FILES)[^\]]*\]\s*\[\s*['\"]name['\"]"),
    _rule("wp-sqli", "WordPress SQL query concatenates request input", "HIGH",
          "CWE-89", (".php",),
          r"\$wpdb->(?:query|get_results|get_var|get_row)\s*\(\s*['\"].*?['\"]\s*\.\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    _rule("php-file-read", "PHP file read with request input", "HIGH",
          "CWE-22", (".php",),
          r"\b(?:file_get_contents|readfile|fopen|file)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"),

    # JavaScript / TypeScript
    _rule("js-eval", "JavaScript eval() with browser-controlled input", "HIGH",
          "CWE-95", (".js", ".ts", ".jsx", ".tsx"),
          r"\beval\s*\(\s*(?:location|document|window|req|params|search)"),
    _rule("js-html", "Unsanitised HTML sink (dangerouslySetInnerHTML)", "MEDIUM",
          "CWE-79", (".js", ".ts", ".jsx", ".tsx"),
          r"dangerouslySetInnerHTML\s*=\s*\{\s*\{?\s*__html"),
    _rule("js-innerhtml", "innerHTML assigned from a variable", "MEDIUM",
          "CWE-79", (".js", ".ts", ".jsx", ".tsx"),
          r"\.innerHTML\s*=\s*(?!['\"])"),

    # Python
    _rule("py-pickle", "pickle.loads() on untrusted data", "HIGH", "CWE-502",
          (".py",), r"\bpickle\.loads?\s*\("),
    _rule("py-yaml", "yaml.load() without a safe loader", "MEDIUM", "CWE-502",
          (".py",), r"\byaml\.load\s*\((?!.*Loader)"),
    _rule("py-shell", "subprocess with shell=True", "MEDIUM", "CWE-78",
          (".py",), r"subprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True"),
    _rule("py-eval", "Python eval/exec on request data", "HIGH", "CWE-95",
          (".py",), r"\b(?:eval|exec)\s*\(\s*(?:request|input|params)"),

    # Secrets (language-agnostic)
    _rule("secret-aws", "AWS access key ID in source", "HIGH", "CWE-798",
          (".php", ".js", ".ts", ".py", ".env", ".json", ".yml", ".yaml", ".txt", ""),
          r"\bAKIA[0-9A-Z]{16}\b"),
    _rule("secret-private-key", "Private key material in source", "CRITICAL",
          "CWE-798", ("", ".pem", ".key", ".txt"),
          r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    _rule("secret-github", "GitHub token in source", "HIGH", "CWE-798",
          ("", ".env", ".json", ".yml", ".yaml", ".txt"),
          r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    _rule("secret-slack", "Slack token in source", "HIGH", "CWE-798",
          ("", ".env", ".json", ".yml", ".yaml", ".txt"),
          r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
]

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv",
             "__pycache__", "target", ".idea", ".next"}
MAX_FILE = 1_500_000


def _fp(path, line, rule_id):
    return hashlib.sha256(f"{path}:{line}:{rule_id}".encode()).hexdigest()[:16]


def scan(root, include=None, max_findings=1000):
    exts = None
    if include:
        exts = {e if e.startswith(".") else "." + e for e in include}
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1].lower()
            if exts is not None and ext not in exts:
                continue
            try:
                if os.path.getsize(path) > MAX_FILE:
                    continue
                text = open(path, "r", encoding="utf-8", errors="ignore").read()
            except Exception:  # noqa: BLE001
                continue
            if "\x00" in text[:1000]:
                continue
            rel = os.path.relpath(path, root)
            for rule in RULES:
                if rule["exts"] and "" not in rule["exts"] and ext not in rule["exts"]:
                    continue
                for lineno, line in enumerate(text.splitlines(), 1):
                    if rule["pattern"].search(line):
                        findings.append({
                            "module": "src_audit",
                            "severity": rule["severity"],
                            "title": rule["title"],
                            "url": f"{path}:{lineno}",
                            "file": path,
                            "line": lineno,
                            "detail": f"{rule['id']} / {rule['cwe']} {rule['note']}".strip(),
                            "evidence": line.strip()[:400],
                            "confidence": "candidate",
                            "fingerprint": _fp(rel, lineno, rule["id"]),
                        })
                        if len(findings) >= max_findings:
                            return findings
    return findings


def main():
    ap = argparse.ArgumentParser(description="Source-assisted sink review")
    ap.add_argument("path", help="file or directory to scan")
    ap.add_argument("-o", "--output", help="write findings JSON here")
    ap.add_argument("--include", help="comma-separated extensions (e.g. .php,.js)")
    ap.add_argument("--json", action="store_true", help="print JSON to stdout")
    ap.add_argument("--max", type=int, default=1000)
    args = ap.parse_args()

    include = args.include.split(",") if args.include else None
    root = args.path
    if os.path.isfile(root):
        findings = scan(os.path.dirname(root) or ".", include=include,
                        max_findings=args.max)
        findings = [f for f in findings if os.path.abspath(f["file"]) == os.path.abspath(root)]
    else:
        findings = scan(root, include=include, max_findings=args.max)

    if args.output:
        with open(args.output, "w") as fh:
            json.dump(findings, fh, indent=2)
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print(f"[ok] {len(findings)} source findings")
        for f in findings[:20]:
            print(f"  [{f['severity']}] {f['file']}:{f['line']} {f['title']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
