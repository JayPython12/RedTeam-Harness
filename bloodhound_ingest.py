#!/usr/bin/env python3
"""bloodhound_ingest.py - turn BloodHound/SharpHound JSON into an attack graph.

Reads the JSON export of an authorized AD assessment, builds identity -> group
-> target edges, and extracts shortest paths from owned principals to Domain
Admin / Enterprise Admin groups.

  python3 bloodhound_ingest.py ./bh-data -o graph.json \
      --owned ALICE@CORP.LOCAL,bob

Output is the external-graph format consumed by attack_graph.py:

  python3 harness.py -t https://app.example --scope scope.yaml \
      --modules cors --graph-input graph.json

No AD connection is made and no credentials are used; this is offline ingest.
"""
import argparse
import glob
import json
import os
import sys
from collections import deque

ESCALATION_RIGHTS = {
    "genericall", "genericwrite", "writedacl", "writeowner", "owns",
    "forcechangepassword", "addmember", "writeaccountrestrictions",
    "allextendedrights", "dcsync", "getchanges", "getchangesall",
    "writeproperty", "addkeycredentiallink", "writespn",
}
HIGH_VALUE_GROUPS = ("domain admins", "enterprise admins", "schema admins",
                     "administrators", "account operators", "backup operators")
HIGH_VALUE_SIDS = ("-512", "-519", "-518", "-544", "-548", "-549")


def _rows(obj):
    if isinstance(obj, dict):
        if "data" in obj and isinstance(obj["data"], list):
            return obj["data"]
        for key in ("users", "groups", "computers", "sessions", "domains"):
            if key in obj:
                return obj[key]
        return []
    return obj if isinstance(obj, list) else []


def _props(obj):
    return obj.get("Properties") or obj.get("properties") or {}


def _name(obj):
    props = _props(obj)
    return str(props.get("name") or props.get("samaccountname")
               or obj.get("name") or obj.get("ObjectIdentifier") or "")


def _sid(obj):
    props = _props(obj)
    return str(obj.get("ObjectIdentifier") or props.get("objectsid")
               or props.get("objectid") or obj.get("ObjectId") or "")


def _owned(obj):
    props = _props(obj)
    return bool(props.get("owned") or obj.get("Owned")
                or obj.get("owned") or props.get("highvalue"))


def _kind_for_group(obj):
    name = _name(obj).lower()
    sid = _sid(obj)
    if any(group in name for group in HIGH_VALUE_GROUPS):
        return "role"
    if any(sid.endswith(suffix) for suffix in HIGH_VALUE_SIDS):
        return "role"
    return "group"


def load_directory(path):
    """Load users/groups/computers/sessions from a directory or single file."""
    if os.path.isdir(path):
        files = []
        for pattern in ("*.json", "*.JSON"):
            files.extend(glob.glob(os.path.join(path, pattern)))
        files = sorted(set(files))
    else:
        files = [path]
    users, groups, computers, sessions, domains = [], [], [], [], []
    for file_path in files:
        try:
            data = json.loads(open(file_path, errors="ignore").read())
        except Exception as exc:  # noqa: BLE001
            print(f"[skip] {file_path}: {exc}", file=sys.stderr)
            continue
        base = os.path.basename(file_path).lower()
        rows = _rows(data)
        if "user" in base:
            users.extend(rows)
        elif "group" in base:
            groups.extend(rows)
        elif "computer" in base:
            computers.extend(rows)
        elif "session" in base:
            sessions.extend(rows)
        elif "domain" in base:
            domains.extend(rows)
        else:
            # Single combined export.
            for row in rows:
                props = _props(row)
                if row.get("Members") is not None:
                    groups.append(row)
                elif row.get("UserSID") and row.get("ComputerSID"):
                    sessions.append(row)
                elif "operatingsystem" in " ".join(map(str, props)).lower():
                    computers.append(row)
                elif props.get("name"):
                    users.append(row)
    return users, groups, computers, sessions, domains


def build(users, groups, computers, sessions, owned_filter=None):
    nodes = {}

    def node(nid, kind, label, **extra):
        if nid:
            nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label,
                                   **extra})

    for user in users:
        sid = _sid(user)
        node(sid, "identity", _name(user), domain=_props(user).get("domain", ""))
    for group in groups:
        sid = _sid(group)
        node(sid, _kind_for_group(group), _name(group),
             domain=_props(group).get("domain", ""))
    for computer in computers:
        sid = _sid(computer)
        node(sid, "endpoint", _name(computer),
             domain=_props(computer).get("domain", ""))
    for session in sessions:
        user_sid = str(session.get("UserSID") or "")
        computer_sid = str(session.get("ComputerSID") or "")
        node(user_sid, "identity", user_sid)
        node(computer_sid, "endpoint", computer_sid)

    edges = []

    def edge(src, dst, action, severity="INFO", confidence="confirmed"):
        if src in nodes and dst in nodes and src != dst:
            edges.append({"from": src, "to": dst, "action": action,
                          "severity": severity, "confidence": confidence,
                          "finding": "BH", "title": "BloodHound export"})

    for group in groups:
        group_sid = _sid(group)
        for member in group.get("Members") or []:
            member_sid = str(member.get("ObjectIdentifier")
                             or member.get("MemberId") or "")
            if not member_sid:
                continue
            node(member_sid,
                 "endpoint" if member.get("ObjectType") == "Computer" else "identity",
                 member.get("ObjectName") or member_sid)
            edge(member_sid, group_sid, "member of")

    for computer in computers:
        target_sid = _sid(computer)
        for ace in computer.get("Aces") or []:
            _ace_edge(ace, target_sid, nodes, edge)
    for user in users:
        target_sid = _sid(user)
        for ace in user.get("Aces") or []:
            _ace_edge(ace, target_sid, nodes, edge)
    for group in groups:
        target_sid = _sid(group)
        for ace in group.get("Aces") or []:
            _ace_edge(ace, target_sid, nodes, edge)

    for session in sessions:
        user_sid = str(session.get("UserSID") or "")
        computer_sid = str(session.get("ComputerSID") or "")
        edge(user_sid, computer_sid, "has session")

    owned = []
    wanted = {w.strip().lower() for w in (owned_filter or []) if w.strip()}
    for user in users:
        name = _name(user).lower()
        sid = _sid(user).lower()
        if _owned(user) or name in wanted or sid in wanted:
            owned.append(_sid(user))
    for group in groups:
        if _owned(group):
            owned.append(_sid(group))
    owned = list(dict.fromkeys(owned))

    targets = [nid for nid, meta in nodes.items() if meta["kind"] == "role"]
    return {"nodes": list(nodes.values()), "edges": edges,
            "entries": owned, "targets": targets}


def _ace_edge(ace, target_sid, nodes, edge):
    right = str(ace.get("RightName") or ace.get("Right") or "").lower()
    if right not in ESCALATION_RIGHTS:
        return
    principal = str(ace.get("PrincipalSID") or ace.get("PrincipalId") or "")
    if not principal:
        return
    nodes.setdefault(principal, {"id": principal, "kind": "identity",
                                 "label": ace.get("PrincipalName") or principal})
    edge(principal, target_sid, f"ACE: {ace.get('RightName') or right}",
         severity="HIGH")


def shortest_paths(graph, max_depth=8):
    adjacency = {}
    for edge in graph["edges"]:
        adjacency.setdefault(edge["from"], []).append(edge)
    targets = set(graph["targets"])
    paths = []
    seen = set()
    all_ids = {n["id"] for n in graph["nodes"]}
    for entry in graph["entries"]:
        if entry not in all_ids:
            continue
        if entry in targets:
            key = (entry,)
            if key not in seen:
                seen.add(key)
                paths.append({"nodes": [entry], "edges": [], "length": 0})
            continue
        queue = deque([(entry, [])])
        visited = {entry}
        while queue:
            current, trail = queue.popleft()
            if len(trail) >= max_depth:
                continue
            if current in targets and trail:
                key = tuple([entry] + [e["to"] for e in trail])
                if key not in seen:
                    seen.add(key)
                    paths.append({
                        "nodes": [entry] + [e["to"] for e in trail],
                        "edges": trail,
                        "length": len(trail),
                    })
                break
            for edge in adjacency.get(current) or []:
                nxt = edge["to"]
                if nxt in visited:
                    continue
                visited.add(nxt)
                queue.append((nxt, trail + [edge]))
    names = {n["id"]: n["label"] for n in graph["nodes"]}
    for path in paths:
        path["labels"] = [names.get(nid, nid) for nid in path["nodes"]]
    return paths


def main():
    parser = argparse.ArgumentParser(description="Ingest BloodHound JSON")
    parser.add_argument("input", help="directory of SharpHound JSON files or one file")
    parser.add_argument("-o", "--output", required=True)
    parser.add_argument("--owned", default="",
                        help="comma-separated owned names or SIDs")
    parser.add_argument("--max-depth", type=int, default=8)
    args = parser.parse_args()

    users, groups, computers, sessions, domains = load_directory(args.input)
    graph = build(users, groups, computers, sessions,
                  owned_filter=args.owned.split(","))
    graph["paths"] = shortest_paths(graph, args.max_depth)
    graph["summary"] = {
        "users": len(users), "groups": len(groups),
        "computers": len(computers), "sessions": len(sessions),
        "owned": len(graph["entries"]), "targets": len(graph["targets"]),
        "paths": len(graph["paths"]),
    }
    with open(args.output, "w") as fh:
        json.dump(graph, fh, indent=2, default=str)

    print(f"[ok] {graph['summary']} -> {args.output}")
    for path in graph["paths"][:20]:
        print("  " + " -> ".join(path["labels"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
