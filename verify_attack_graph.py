#!/usr/bin/env python3
"""Behavioural test for attack_graph.py."""
import json
import sys
import tempfile

sys.path.insert(0, ".")
import attack_graph as A


def findings():
    return [
        {"id": "F1", "module": "authz", "class": "auth-bypass",
         "title": "Unauthenticated admin access",
         "url": "https://app.test/api/admin", "method": "GET",
         "severity": "HIGH", "confidence": "confirmed"},
        {"id": "F2", "module": "creds", "class": "exposure",
         "title": "Config file exposed", "url": "https://app.test/api/admin",
         "method": "GET", "severity": "HIGH", "confidence": "confirmed"},
        {"id": "F3", "module": "creds", "class": "creds",
         "title": "API key leaked", "url": "https://app.test/api/admin",
         "method": "GET", "severity": "CRITICAL", "confidence": "confirmed"},
        {"id": "F4", "module": "ssrf", "class": "ssrf",
         "title": "Metadata SSRF", "url": "https://app.test/fetch",
         "method": "POST", "severity": "CRITICAL", "confidence": "candidate"},
    ]


def main():
    results = []
    graph = A.analyze(findings())
    chains = [" -> ".join(n["label"] for n in p["nodes"]) for p in graph["paths"]]
    ok = (any("API key leaked" in c for c in chains)
          and any("Config file exposed" in c for c in chains)
          and any("Metadata SSRF" in c for c in chains)
          and all(c.startswith("Internet") for c in chains))
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] findings graph paths: {len(chains)}")
    for chain in chains[:5]:
        print(f"    {chain}")

    # Confirmed vs candidate path confidence.
    by_title = {}
    for path in graph["paths"]:
        by_title[path["nodes"][-1]["label"]] = path
    ok = (by_title["API key leaked"]["confidence"] == "confirmed"
          and by_title["Metadata SSRF"]["confidence"] == "candidate")
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] confidence propagation")

    # Every edge and path carries an explicit observed/theoretical/inferred
    # status. Confirmed findings are observed; candidates are theoretical;
    # connector edges are inferred.
    allowed = {"observed", "theoretical", "inferred"}
    statuses = {e.get("status") for e in graph["edges"]}
    ok = statuses <= allowed and {"observed", "theoretical", "inferred"} <= statuses
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] edge statuses: {sorted(statuses)}")
    ok = all(p.get("status") in allowed for p in graph["paths"])
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] path statuses present")

    # External identity graph (BloodHound-style) is merged and entered from
    # the owned identity, not from the internet.
    external = {
        "nodes": [
            {"id": "identity:alice", "kind": "identity", "label": "ALICE"},
            {"id": "group:helpdesk", "kind": "group", "label": "HELPDESK"},
            {"id": "role:da", "kind": "role", "label": "DOMAIN ADMINS"},
        ],
        "edges": [
            {"from": "identity:alice", "to": "group:helpdesk",
             "action": "member of", "severity": "INFO",
             "confidence": "confirmed", "finding": "BH"},
            {"from": "group:helpdesk", "to": "role:da",
             "action": "ACE: GenericAll", "severity": "HIGH",
             "confidence": "confirmed", "finding": "BH"},
        ],
        "entries": ["identity:alice"],
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(external, fh)
        path = fh.name
    loaded = A.load_external(path)
    ad = A.analyze([], loaded)
    ok = (len(ad["paths"]) == 1
          and ad["paths"][0]["severity"] == "HIGH"
          and ad["paths"][0]["nodes"][0]["label"] == "ALICE"
          and ad["paths"][0]["nodes"][-1]["label"] == "DOMAIN ADMINS")
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] external graph path: "
          f"{[n['label'] for n in ad['paths'][0]['nodes']] if ad['paths'] else []}")

    # Invalid external edge is rejected.
    bad = dict(external)
    bad["edges"] = [{"from": "identity:nobody", "to": "role:da"}]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(bad, fh)
        bad_path = fh.name
    try:
        A.analyze([], A.load_external(bad_path))
        ok = False
    except ValueError:
        ok = True
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] invalid external edge rejected")

    section = A.render_report_section(graph["paths"])
    ok = ("## Inferred Attack Paths" in section
          and "Path evidence" in section
          and "Status" in section
          and "API key leaked" in section)
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] report section renders")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
