#!/usr/bin/env python3
"""Behavioural tests for src_audit.py (source-assisted sinks)."""
import json
import os
import sys
import tempfile

sys.path.insert(0, ".")
import src_audit as S  # noqa: E402

PHP = """<?php
function handle() {
  system($_GET['cmd']);
  $wpdb->query("SELECT * FROM t WHERE id=".$_GET['id']);
  $x = unserialize($_POST['data']);
  include($_REQUEST['page']);
}
"""

JS = """function render(x) {
  eval(location.hash);
  return <div dangerouslySetInnerHTML={{__html: x}} />;
}
"""

PY = """import pickle, subprocess
def load(request):
    return pickle.loads(request.data)
def run(cmd):
    return subprocess.run(cmd, shell=True)
"""

ENV = """AWS_KEY=AKIAABCDEFGHIJKLMNOP
-----BEGIN RSA PRIVATE KEY-----
"""


def main():
    with tempfile.TemporaryDirectory() as d:
        files = {
            "plugin.php": PHP,
            "app.js": JS,
            "util.py": PY,
            "config.env": ENV,
        }
        for name, content in files.items():
            with open(os.path.join(d, name), "w") as fh:
                fh.write(content)

        findings = S.scan(d)
        titles = [f["title"] for f in findings]
        checks = [
            any("command execution" in t for t in titles),
            any("SQL query concatenates" in t for t in titles),
            any("unserialize" in t for t in titles),
            any("include/require" in t for t in titles),
            any("eval() with browser" in t for t in titles),
            any("dangerouslySetInnerHTML" in t for t in titles),
            any("pickle.loads" in t for t in titles),
            any("shell=True" in t for t in titles),
            any("AWS access key" in t for t in titles),
            any("Private key" in t for t in titles),
            all(f["fingerprint"] for f in findings),
            len({f["fingerprint"] for f in findings}) == len(findings),
        ]
        ok = all(checks)
        print(f"[{'PASS' if ok else 'FAIL'}] source sinks: {len(findings)} findings")
        if not ok:
            print("  checks:", checks)
            print("  titles:", titles)

        out = os.path.join(d, "findings.json")
        sys.argv = ["src_audit.py", d, "-o", out]
        S.main()
        written = json.load(open(out))
        cli_ok = len(written) == len(findings)
        print(f"[{'PASS' if cli_ok else 'FAIL'}] CLI JSON output: {len(written)}")

    print("\nRESULT:", "ALL PASS" if ok and cli_ok else "FAILURES")
    return 0 if ok and cli_ok else 1


if __name__ == "__main__":
    sys.exit(main())
