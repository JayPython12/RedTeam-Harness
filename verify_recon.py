#!/usr/bin/env python3
"""Behavioural tests for modules/recon.py (probe_live_hosts parsing).

Injects a fake `httpx` to exercise the JSON-lines -> live-host decision and
file output. This tests the wrapper contract, not ProjectDiscovery httpx.
"""
import contextlib
import importlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
sys.path.insert(0, "modules")
import modules.recon as R  # noqa: E402
importlib.reload(R)


def make_fake_httpx(bindir, lines):
    path = os.path.join(bindir, "httpx")
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\n")
        for line in lines:
            fh.write(f"echo '{line}'\n")
        fh.write("exit 0\n")
    os.chmod(path, 0o755)


def run_case(name, lines, expect):
    with tempfile.TemporaryDirectory() as d:
        bindir = os.path.join(d, "bin")
        os.makedirs(bindir)
        make_fake_httpx(bindir, lines)
        outdir = Path(d) / "out"
        outdir.mkdir()
        subs = outdir / "subs.txt"
        subs.write_text("a.example\n")

        old = os.environ.get("PATH", "")
        os.environ["PATH"] = bindir + ":" + old
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                live, live_file = R.probe_live_hosts(subs, outdir)
        finally:
            os.environ["PATH"] = old

        detail = outdir / "live_hosts_detail.json"
        parsed = json.loads(detail.read_text()) if detail.exists() else None
        ok = (len(live) == expect and live_file.exists()
              and isinstance(parsed, list) and len(parsed) == expect)
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: live={len(live)} "
              f"(want {expect})")
        return ok


def main():
    two = [
        '{"url":"https://a.example","status_code":200}',
        '{"url":"https://b.example","status_code":404}',
    ]
    results = [
        run_case("httpx returns no hosts", [], 0),
        run_case("httpx returns two JSON lines", two, 2),
    ]
    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
