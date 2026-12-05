#!/usr/bin/env python3
"""Behavioural test for the curated RedCat adoption."""
import csv
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, ".")
import harness

ROOT = Path(__file__).resolve().parent
REDCAT = ROOT / "skills" / "redcat"
TSV = REDCAT / "selected.tsv"
LICENSES = REDCAT / "licenses"
CHECKLISTS = REDCAT / "checklists"
COPIED = REDCAT / "copied"

COLUMNS = ["slug", "title", "source_skill", "repo", "source_url", "license",
           "adoption", "module", "triggers", "local_path", "checklist"]
PERMISSIVE = {"MIT", "Apache-2.0"}


def _rows():
    with open(TSV, newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def _license_file(repo):
    return LICENSES / (repo.replace("/", "__") + ".txt")


def _route(hint):
    p = subprocess.run(
        [sys.executable, str(REDCAT / "route.py"), "--hint", hint, "--json"],
        capture_output=True, text=True, timeout=30)
    try:
        data = json.loads(p.stdout) if p.stdout.strip() else []
    except json.JSONDecodeError:
        data = []
    return p.returncode, data


def main():
    results = []

    ok = TSV.is_file()
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] selected.tsv exists")
    if not ok:
        print("\nRESULT: FAILURES")
        return 1

    rows = _rows()
    ok = rows and list(rows[0].keys()) == COLUMNS
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] selected.tsv columns")

    slugs = [r["slug"] for r in rows]
    ok = len(slugs) == len(set(slugs))
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] slugs unique ({len(slugs)})")

    copied = [r for r in rows if r["adoption"] == "copied"]
    reference = [r for r in rows if r["adoption"] == "reference"]
    ok = len(copied) >= 10 and len(reference) >= 10
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] curated counts: "
          f"{len(copied)} copied / {len(reference)} reference")

    bad = []
    for r in rows:
        if r["adoption"] not in ("copied", "reference"):
            bad.append(f"{r['slug']}: bad adoption")
        if not r["source_url"].startswith("https://github.com/"):
            bad.append(f"{r['slug']}: bad source_url")
        modules = [m.strip() for m in r["module"].split(",") if m.strip()]
        missing = [m for m in modules if m not in harness.MODULES]
        if missing:
            bad.append(f"{r['slug']}: unknown modules {missing}")
        if r["checklist"] != "-" and not (ROOT / r["checklist"]).is_file():
            bad.append(f"{r['slug']}: missing checklist {r['checklist']}")
    ok = not bad
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] row metadata/modules/checklists")
    for item in bad[:10]:
        print(f"    - {item}")

    bad = []
    for r in copied:
        if r["license"] not in PERMISSIVE:
            bad.append(f"{r['slug']}: non-permissive {r['license']}")
        local = ROOT / r["local_path"]
        if not local.is_file():
            bad.append(f"{r['slug']}: missing {r['local_path']}")
        if local.parent.name != r["slug"]:
            bad.append(f"{r['slug']}: local path not in slug dir")
        if not (local.parent / "SOURCE.md").is_file():
            bad.append(f"{r['slug']}: missing SOURCE.md")
        if not _license_file(r["repo"]).is_file():
            bad.append(f"{r['slug']}: missing license text")
    ok = not bad
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] copied skills + licenses + SOURCE.md")
    for item in bad[:10]:
        print(f"    - {item}")

    bad = []
    for r in reference:
        if r["local_path"] != "-":
            bad.append(f"{r['slug']}: reference has local_path")
        if r["checklist"] == "-" or not (ROOT / r["checklist"]).is_file():
            bad.append(f"{r['slug']}: missing reference checklist")
        if r["license"] in ("AGPL-3.0", "no-license-file") or "repository-error" in r["license"]:
            if (COPIED / r["slug"] / "SKILL.md").exists():
                bad.append(f"{r['slug']}: non-permissive content copied")
    ok = not bad
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] reference rows are not copied")
    for item in bad[:10]:
        print(f"    - {item}")

    ok = (REDCAT / "README.md").is_file()
    text = (REDCAT / "README.md").read_text() if ok else ""
    ok = ok and "MIT" in text and "AGPL" in text
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] README documents licensing policy")

    ok = (ROOT / "docs" / "adopted-from.md").is_file()
    text = (ROOT / "docs" / "adopted-from.md").read_text() if ok else ""
    ok = ok and "RedCat" in text and "PathScout" in text
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] docs/adopted-from.md exists")

    for hint, expected in (
        ("graphql introspection bola", {"graphql", "api-security-general"}),
        ("ssrf cloud metadata", {"ssrf", "cloud-misconfig"}),
        ("password reset account takeover", {"ato", "auth-bypass",
                                             "brute-force-ratelimit"}),
    ):
        rc, data = _route(hint)
        found = {item["slug"] for item in data}
        ok = rc == 0 and bool(found & expected)
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] route '{hint}' -> {sorted(found)}")

    rc, data = _route("zzzz no such thing")
    ok = rc == 2 and data == []
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] route no-match exits 2")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
