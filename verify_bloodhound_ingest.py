#!/usr/bin/env python3
"""Behavioural test for bloodhound_ingest.py (offline AD graph ingest)."""
import json
import os
import sys
import tempfile

sys.path.insert(0, ".")
import attack_graph
import bloodhound_ingest as BH

ALICE = "S-1-5-21-1-1105"
BOB = "S-1-5-21-1-1106"
DA = "S-1-5-21-1-512"
HELPDESK = "S-1-5-21-1-2001"


def write(path, name, rows):
    with open(os.path.join(path, name), "w") as fh:
        json.dump({"data": rows}, fh)


def main():
    results = []
    with tempfile.TemporaryDirectory() as d:
        write(d, "users.json", [
            {"ObjectIdentifier": ALICE,
             "Properties": {"name": "ALICE@CORP.LOCAL", "owned": True}},
            {"ObjectIdentifier": BOB,
             "Properties": {"name": "BOB@CORP.LOCAL"}},
            {"ObjectIdentifier": "S-1-5-21-1-1107",
             "Properties": {"name": "CAROL@CORP.LOCAL"}},
        ])
        write(d, "groups.json", [
            {"ObjectIdentifier": DA,
             "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
             "Members": [{"ObjectIdentifier": BOB, "ObjectType": "User",
                          "ObjectName": "BOB@CORP.LOCAL"}],
             "Aces": [{"PrincipalSID": HELPDESK, "RightName": "GenericAll"}]},
            {"ObjectIdentifier": HELPDESK,
             "Properties": {"name": "HELPDESK@CORP.LOCAL"},
             "Members": [{"ObjectIdentifier": ALICE, "ObjectType": "User",
                          "ObjectName": "ALICE@CORP.LOCAL"}]},
        ])
        write(d, "computers.json", [
            {"ObjectIdentifier": "S-1-5-21-1-3001",
             "Properties": {"name": "DC01.CORP.LOCAL"}},
        ])
        users, groups, computers, sessions, domains = BH.load_directory(d)
        ok = (len(users) == 3 and len(groups) == 2 and len(computers) == 1)
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] load directory: "
              f"{len(users)} users, {len(groups)} groups, "
              f"{len(computers)} computers")

        graph = BH.build(users, groups, computers, sessions,
                         owned_filter=["ALICE@CORP.LOCAL"])
        graph["paths"] = BH.shortest_paths(graph)
        labels = [p["labels"] for p in graph["paths"]]
        expected = ["ALICE@CORP.LOCAL", "HELPDESK@CORP.LOCAL",
                    "DOMAIN ADMINS@CORP.LOCAL"]
        ok = (len(graph["entries"]) == 1
              and len(graph["targets"]) == 1
              and labels == [expected])
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] shortest path owned -> DA: {labels}")

        out = os.path.join(d, "graph.json")
        with open(out, "w") as fh:
            json.dump(graph, fh, default=str)
        external = attack_graph.load_external(out)
        merged = attack_graph.analyze([], external)
        ok = (len(merged["paths"]) == 1
              and merged["paths"][0]["severity"] == "HIGH"
              and merged["paths"][0]["nodes"][-1]["label"] ==
              "DOMAIN ADMINS@CORP.LOCAL")
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] graph consumed by attack_graph")

        unowned = [u for u in users
                   if "owned" not in (u.get("Properties") or {})]
        no_owned = BH.build(unowned, groups, computers, sessions,
                            owned_filter=[])
        no_owned["paths"] = BH.shortest_paths(no_owned)
        ok = len(no_owned["entries"]) == 0 and len(no_owned["paths"]) == 0
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] no owned principal -> no paths")

    print("\nRESULT:", "ALL PASS" if all(results) else "FAILURES")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
