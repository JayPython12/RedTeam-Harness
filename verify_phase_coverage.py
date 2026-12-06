#!/usr/bin/env python3
"""Behavioural tests for kill-chain phase/operator coverage."""
import sys

sys.path.insert(0, ".")
import attack_graph as A


def findings():
    return [
        {"id": "F1", "module": "recon", "class": "recon",
         "title": "Live service", "url": "https://app.test/", "method": "GET",
         "severity": "INFO", "confidence": "confirmed"},
        {"id": "F2", "module": "authz", "class": "auth-bypass",
         "title": "Admin access", "url": "https://app.test/admin",
         "method": "GET", "severity": "HIGH", "confidence": "confirmed"},
        {"id": "F3", "module": "creds", "class": "creds",
         "title": "API key leaked", "url": "https://app.test/config",
         "method": "GET", "severity": "CRITICAL", "confidence": "confirmed"},
        {"id": "F4", "module": "ssrf", "class": "ssrf",
         "title": "Metadata SSRF", "url": "https://app.test/fetch",
         "method": "POST", "severity": "HIGH", "confidence": "candidate"},
        {"id": "F5", "module": "defi", "class": "oracle-manipulation",
         "title": "Oracle manipulation", "url": "https://app.test/vault",
         "method": "POST", "severity": "CRITICAL", "confidence": "confirmed"},
    ]


def main():
    results = []

    def check(label, ok):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")

    graph = A.analyze(findings())
    check("edges carry phase/operator",
          all(e.get("phase") in A.PHASES and e.get("operator")
              for e in graph["edges"]))
    phases = {e.get("phase") for e in graph["edges"]}
    check("expected phases present",
          {"recon", "initial_access", "credential_access",
           "lateral_movement", "impact"} <= phases)

    rows = A.phase_coverage(
        graph, selected_modules=["recon", "authz", "creds", "ssrf",
                                 "defi", "fileupload"])
    by_phase = {row["phase"]: row for row in rows}
    check("selected phase covered", by_phase["recon"]["status"] == "covered" and
          by_phase["initial_access"]["status"] == "covered")
    check("credential phase covered",
          by_phase["credential_access"]["status"] == "covered")
    check("selected phase without evidence is a gap",
          by_phase["execution"]["selected"] and
          by_phase["execution"]["status"] == "gap")

    theory = A.phase_coverage(graph, selected_modules=["recon", "authz", "creds", "defi"])
    by_phase2 = {row["phase"]: row for row in theory}
    check("unselected theoretical phase is theory-only",
          by_phase2["lateral_movement"]["status"] == "theory-only")

    section = A.render_phase_section(
        graph, selected_modules=["recon", "authz", "creds", "ssrf",
                                 "defi", "fileupload"])
    check("phase report renders",
          "## Phase Coverage" in section and "| execution |" in section and
          "gap" in section and "Phase summary:" in section)

    check("unknown module defaults to initial_access",
          A.phase_for({"module": "brand-new"})[0] == "initial_access")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
