#!/usr/bin/env python3
"""Behavioural test for methodology.py and the ATT&CK/WSTG annotations."""
import ast
import glob
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")
import knowledge
import methodology


def known_modules():
    tree = ast.parse(Path("harness.py").read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "MODULES"
                for t in node.targets):
            return [k.value for k in node.value.keys]
    raise RuntimeError("MODULES not found")


def main():
    results = []
    known = known_modules()

    # 1. Every shipped playbook parses and only references real modules.
    ok = True
    for path in sorted(glob.glob("playbooks/*.yaml")):
        pb = methodology.playbook(path)
        modules = methodology.ordered_modules(pb, known)
        ok = ok and bool(modules) and len(modules) == len(set(modules))
        print(f"[INFO] {path}: {len(pb['phases'])} phases, {len(modules)} modules")
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] shipped playbooks validate against MODULES")

    # 2. Phases flatten in order and de-duplicate.
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
        fh.write("""name: t
phases:
  - name: one
    modules: [recon, authz]
  - name: two
    modules: [authz, ssrf]
""")
        path = fh.name
    pb = methodology.playbook(path)
    mods = methodology.ordered_modules(pb, known)
    ok = mods == ["recon", "authz", "ssrf"]
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] phase order + dedupe: {mods}")

    # 3. Unknown module is rejected.
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
        fh.write("name: t\nphases:\n  - name: one\n    modules: [not_a_module]\n")
        path2 = fh.name
    try:
        methodology.ordered_modules(methodology.playbook(path2), known)
        ok = False
    except ValueError:
        ok = True
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] unknown module rejected")

    # 4. ATT&CK annotation for BOLA and SQLi.
    bola = {"id": "F-1", "module": "authz", "class": "access-control",
            "title": "BOLA"}
    sqli = {"id": "F-2", "module": "sqli", "class": "sqli", "title": "SQLi"}
    knowledge.annotate(bola)
    knowledge.annotate(sqli)
    ok = (any(a["id"] == "T1190" for a in bola["attack"])
          and any(a["id"] == "T1190" for a in sqli["attack"])
          and bola["cwe"] == "CWE-639")
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] ATT&CK + CWE annotation: "
          f"{[a['id'] for a in bola['attack']]}")

    # 5. Tactic coverage counts distinct findings.
    rows = {r["tactic"]: r for r in methodology.attack_coverage([bola, sqli])}
    ok = (rows["Initial Access"]["findings"] == 2
          and "T1190" in rows["Initial Access"]["techniques"]
          and rows["Privilege Escalation"]["findings"] == 1)
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] ATT&CK tactic coverage: "
          f"Initial Access={rows['Initial Access']['findings']}")

    # 6. API Top 10 maps modules and findings, and distinguishes untested.
    methodology.annotate_findings([bola, sqli])
    api = {r["id"]: r for r in methodology.api_coverage([bola, sqli], ["ssrf"])}
    ok = (bola["api_top10"] == ["API1", "API5"]
          and api["API1"]["status"] == "finding"
          and api["API7"]["status"] == "tested"
          and api["API2"]["status"] == "not tested")
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] OWASP API Top 10 coverage: "
          f"API1={api['API1']['status']} API7={api['API7']['status']} "
          f"API2={api['API2']['status']}")

    # 7. Report section renders frameworks and both tables.
    section = methodology.render_report_section([bola], ["authz"])
    ok = ("## Methodology Coverage" in section
          and "MITRE ATT&CK" in section
          and "OWASP API Security Top 10" in section
          and "T1190" in section
          and "API1" in section)
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] report section renders")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
