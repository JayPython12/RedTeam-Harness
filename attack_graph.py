#!/usr/bin/env python3
"""attack_graph.py - derive attack paths from findings and external graphs.

Inspired by BloodHound's "identity -> resource" reasoning, but kept explicit:
every edge cites the finding that produced it, and inferred connector edges are
labelled `inferred`. A path is a review aid, not a new vulnerability.

Graph input (optional, from bloodhound_ingest.py or a manual export):

{
  "nodes": [{"id": "identity:alice", "kind": "identity", "label": "ALICE"}],
  "edges": [{"from": "identity:alice", "to": "role:domain-admins",
             "action": "member of", "severity": "CRITICAL",
             "confidence": "candidate", "finding": "BH-1"}],
  "entries": ["identity:alice"]
}
"""
import json
import re
from urllib.parse import urlparse

SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
CONF_RANK = {"confirmed": 0, "candidate": 1}
HIGH_VALUE = {"credential", "host", "role"}
MEDIUM_VALUE = {"resource", "session"}

PHASES = (
    "recon", "discovery", "initial_access", "execution", "persistence",
    "privilege_escalation", "credential_access", "lateral_movement",
    "collection", "exfiltration", "impact",
)
OPERATOR_BY_PHASE = {
    "recon": "Recon",
    "discovery": "Scanner",
    "initial_access": "Exploiter",
    "execution": "Exploiter",
    "persistence": "Ghost",
    "privilege_escalation": "Infiltrator",
    "credential_access": "Infiltrator",
    "lateral_movement": "Infiltrator",
    "collection": "Exfiltrator",
    "exfiltration": "Exfiltrator",
    "impact": "Analyst",
}
MODULE_PHASE = {
    "recon": "recon",
    "infra": "recon",
    "cloud": "recon",
    "framework": "recon",
    "protocol": "recon",
    "wordpress": "recon",
    "paths": "recon",
    "csp": "recon",
    "openapi_drive": "discovery",
    "coverage_fuzz": "discovery",
    "discovery": "discovery",
    "shadow_api": "discovery",
    "api_advanced": "initial_access",
    "injection": "initial_access",
    "auth": "initial_access",
    "authz": "initial_access",
    "idor": "initial_access",
    "graphql_authz": "initial_access",
    "business_logic": "initial_access",
    "bizlogic": "initial_access",
    "flow_engine": "initial_access",
    "race_engine": "initial_access",
    "race": "initial_access",
    "csrf": "initial_access",
    "captcha": "initial_access",
    "waf": "initial_access",
    "websocket": "initial_access",
    "desync": "initial_access",
    "cache_poison": "initial_access",
    "dep_confusion": "initial_access",
    "agent_binding": "initial_access",
    "ai": "initial_access",
    "xss": "execution",
    "dom_xss": "execution",
    "xss_context": "execution",
    "xss_multi": "execution",
    "upload_xss": "execution",
    "fileupload": "execution",
    "sqli": "collection",
    "cmd_injection": "execution",
    "deser": "execution",
    "nextjs_rce": "execution",
    "objects": "execution",
    "creds": "credential_access",
    "jwt_audit": "credential_access",
    "oauth": "credential_access",
    "oauth_flow": "credential_access",
    "cloud_id": "credential_access",
    "ssrf": "lateral_movement",
    "ssrf_proof": "lateral_movement",
    "defi": "impact",
    "defi_adv": "impact",
    "defi_poc": "impact",
}
CLASS_PHASE = {
    "auth-bypass": "initial_access",
    "misconfig": "initial_access",
    "vulnerable-component": "initial_access",
    "open-redirect": "initial_access",
    "exposure": "collection",
    "creds": "credential_access",
    "ssrf": "lateral_movement",
    "cloud": "credential_access",
    "access-control": "collection",
    "cors": "collection",
    "jwt": "credential_access",
    "xss": "collection",
    "file-upload": "execution",
    "command-injection": "execution",
    "deserialization": "execution",
    "race": "initial_access",
    "mass-assignment": "privilege_escalation",
    "path-traversal": "collection",
    "crlf": "initial_access",
    "sqli": "collection",
    "nmap": "recon",
    "recon": "recon",
    "shadow_api": "discovery",
    "captcha": "initial_access",
}


def phase_for(finding):
    """Return (phase, operator) for a finding, defaulting conservatively."""
    module = str((finding or {}).get("module") or "").lower()
    cls = str((finding or {}).get("class") or "").lower()
    phase = MODULE_PHASE.get(module) or CLASS_PHASE.get(cls) or "initial_access"
    return phase, OPERATOR_BY_PHASE.get(phase, "Exploiter")

# class/module -> (source kind, destination kind, action)
RULES = {
    "auth-bypass": ("internet", "endpoint", "reach without authentication"),
    "misconfig": ("internet", "endpoint", "abuse misconfiguration"),
    "vulnerable-component": ("internet", "endpoint", "exploit known-vulnerable service"),
    "open-redirect": ("internet", "endpoint", "redirect primitive"),
    "exposure": ("endpoint", "resource", "read exposed data"),
    "creds": ("endpoint", "credential", "leak credential"),
    "ssrf": ("endpoint", "credential", "reach internal or metadata service"),
    "cloud": ("endpoint", "credential", "obtain cloud credential"),
    "access-control": ("identity", "resource", "access another object"),
    "cors": ("identity", "resource", "read cross-origin data"),
    "jwt": ("identity", "role", "forge privileged token"),
    "xss": ("identity", "session", "steal session"),
    "file-upload": ("endpoint", "host", "upload web shell"),
    "command-injection": ("endpoint", "host", "execute command"),
    "deserialization": ("endpoint", "host", "execute code"),
    "race": ("identity", "resource", "abuse race window"),
    "mass-assignment": ("identity", "role", "assign privileged field"),
    "path-traversal": ("endpoint", "resource", "read arbitrary file"),
    "crlf": ("endpoint", "resource", "inject response"),
    "sqli": ("endpoint", "resource", "extract data"),
    "nmap": ("internet", "endpoint", "reach discovered service"),
    "recon": ("internet", "endpoint", "reach discovered service"),
    "shadow_api": ("internet", "endpoint", "reach undocumented endpoint"),
    "captcha": ("internet", "identity", "create account"),
}

MODULE_RULES = {
    "nmap": RULES["nmap"],
    "recon": RULES["recon"],
    "shadow_api": RULES["shadow_api"],
    "captcha": RULES["captcha"],
    "defi": ("endpoint", "resource", "manipulate financial state"),
    "defi_adv": ("endpoint", "resource", "manipulate financial state"),
    "defi_poc": ("endpoint", "resource", "manipulate financial state"),
}


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")[:60] or "item"


def _host(url):
    try:
        return urlparse(str(url)).hostname or str(url).split("/")[0]
    except Exception:  # noqa: BLE001
        return "unknown"


def _path(url):
    try:
        return urlparse(str(url)).path or "/"
    except Exception:  # noqa: BLE001
        return "/"


def _node(nodes, node_id, kind, label, **extra):
    if node_id not in nodes:
        nodes[node_id] = {"id": node_id, "kind": kind, "label": label, **extra}
    return node_id


def _edge(edges, src, dst, action, finding, severity, confidence,
          inferred=False, status=None, phase=None, operator=None):
    if status is None:
        status = ("inferred" if inferred else
                  "observed" if str(confidence) == "confirmed" else
                  "theoretical")
    if phase is None or operator is None:
        inferred_phase, inferred_operator = phase_for(finding)
        phase = phase or inferred_phase
        operator = operator or inferred_operator
    edges.append({
        "from": src, "to": dst, "action": action,
        "finding": finding.get("id") or finding.get("fingerprint") or "",
        "title": finding.get("title", ""),
        "severity": severity, "confidence": confidence,
        "inferred": inferred, "status": status,
        "phase": phase, "operator": operator,
    })


def _identity_label(finding):
    req = finding.get("request") or {}
    return str(req.get("identity") or finding.get("identity") or "attacker")


def build(findings, external=None):
    """Build a directed graph from findings plus an optional external graph."""
    nodes = {"internet": {"id": "internet", "kind": "internet",
                          "label": "Internet"}}
    edges = []
    entries = ["internet"]
    entry_identities = []

    for finding in findings:
        url = finding.get("url") or (finding.get("request") or {}).get("url") or ""
        host = _host(url)
        path = _path(url)
        ep_id = _node(nodes, f"endpoint:{host}{path}", "endpoint",
                      f"{finding.get('method', 'GET')} {host}{path}",
                      host=host, path=path)
        # The scanner reached this endpoint, so an attacker can too. This is
        # the entry edge that lets later edges (SSRF, leak, upload) form paths.
        if not _has_edge(edges, "internet", ep_id):
            _edge(edges, "internet", ep_id, "reach endpoint", finding,
                  "INFO", str(finding.get("confidence") or "candidate"),
                  phase="recon", operator="Recon")
        cls = str(finding.get("class") or "")
        module = str(finding.get("module") or "")
        rule = RULES.get(cls) or MODULE_RULES.get(module)
        if not rule:
            continue
        src_kind, dst_kind, action = rule
        sev = str(finding.get("severity") or "INFO").upper()
        conf = str(finding.get("confidence") or "candidate")

        if src_kind == "internet":
            src = "internet"
        elif src_kind == "endpoint":
            src = ep_id
        elif src_kind == "identity":
            ident = _identity_label(finding)
            src = _node(nodes, f"identity:{ident}", "identity", ident)
            entry_identities.append(src)
        else:
            continue

        if dst_kind == "endpoint":
            dst = ep_id
        elif dst_kind == "resource":
            dst = _node(nodes, f"resource:{_slug(finding.get('title'))}",
                        "resource", finding.get("title", "resource"),
                        host=host)
        elif dst_kind == "credential":
            dst = _node(nodes, f"credential:{_slug(finding.get('title'))}",
                        "credential", finding.get("title", "credential"),
                        host=host)
        elif dst_kind == "host":
            dst = _node(nodes, f"host:{host}", "host", host, host=host)
        elif dst_kind == "role":
            role = "admin" if re.search(r"admin", json.dumps(finding), re.I) else "privileged"
            dst = _node(nodes, f"role:{role}", "role", role)
        elif dst_kind == "identity":
            dst = _node(nodes, f"identity:{_slug(finding.get('title'))}",
                        "identity", finding.get("title", "account"))
        elif dst_kind == "session":
            ident = _identity_label(finding)
            dst = _node(nodes, f"session:{ident}", "session", f"{ident} session")
        else:
            continue
        _edge(edges, src, dst, action, finding, sev, conf)

    _connectors(nodes, edges)
    entries += [item for item in dict.fromkeys(entry_identities)
                if item not in entries]

    if external:
        for node in external.get("nodes") or []:
            if not node.get("id") or not node.get("kind"):
                raise ValueError("external node needs id and kind")
            nodes.setdefault(node["id"], {"id": node["id"],
                                          "kind": node["kind"],
                                          "label": node.get("label", node["id"])})
        for edge in external.get("edges") or []:
            if edge.get("from") not in nodes or edge.get("to") not in nodes:
                raise ValueError(f"external edge references unknown node: {edge}")
            confidence = str(edge.get("confidence") or "candidate")
            status = edge.get("status") or (
                "inferred" if edge.get("inferred") else
                "observed" if confidence == "confirmed" else
                "theoretical")
            if status not in ("observed", "theoretical", "inferred"):
                raise ValueError(f"invalid edge status: {status}")
            phase, operator = phase_for(edge)
            edges.append({**edge,
                          "severity": str(edge.get("severity") or "INFO").upper(),
                          "confidence": confidence,
                          "status": status,
                          "phase": edge.get("phase") or phase,
                          "operator": edge.get("operator") or operator})
        entries = list(dict.fromkeys(
            list(external.get("entries") or []) + entries))

    return {"nodes": list(nodes.values()), "edges": edges, "entries": entries}


def _connectors(nodes, edges):
    """Add clearly-labelled inferred edges between existing node kinds."""
    creds = [n["id"] for n in nodes.values() if n["kind"] == "credential"]
    resources = [n["id"] for n in nodes.values() if n["kind"] == "resource"]
    hosts = [n["id"] for n in nodes.values() if n["kind"] == "host"]
    roles = [n["id"] for n in nodes.values() if n["kind"] == "role"]

    for cred in creds[:10]:
        for res in resources[:10]:
            if not _has_edge(edges, cred, res):
                edges.append({"from": cred, "to": res,
                              "action": "use credential to read data",
                              "finding": "inferred", "title": "Inferred connector",
                              "severity": "INFO", "confidence": "candidate",
                              "inferred": True, "status": "inferred",
                              "phase": "collection", "operator": "Exfiltrator"})
    for host in hosts[:10]:
        for cred in creds[:10]:
            if not _has_edge(edges, host, cred):
                edges.append({"from": host, "to": cred,
                              "action": "harvest credentials from host",
                              "finding": "inferred", "title": "Inferred connector",
                              "severity": "INFO", "confidence": "candidate",
                              "inferred": True, "status": "inferred",
                              "phase": "credential_access", "operator": "Infiltrator"})
    for role in roles[:5]:
        for res in resources[:10]:
            if not _has_edge(edges, role, res):
                edges.append({"from": role, "to": res,
                              "action": "use privileged role",
                              "finding": "inferred", "title": "Inferred connector",
                              "severity": "INFO", "confidence": "candidate",
                              "inferred": True, "status": "inferred",
                              "phase": "privilege_escalation",
                              "operator": "Infiltrator"})


def _has_edge(edges, src, dst):
    return any(e["from"] == src and e["to"] == dst for e in edges)


def load_external(path):
    data = json.loads(open(path).read())
    if not isinstance(data, dict):
        raise ValueError("graph input must be a JSON object")
    return data


def find_paths(graph, max_depth=7, limit=25):
    nodes = {n["id"]: n for n in graph["nodes"]}
    adjacency = {}
    for edge in graph["edges"]:
        adjacency.setdefault(edge["from"], []).append(edge)

    targets = {nid for nid, n in nodes.items()
               if n["kind"] in HIGH_VALUE | MEDIUM_VALUE}
    paths = {}

    def walk(current, visited, trail, depth):
        if depth > max_depth:
            return
        for edge in adjacency.get(current) or []:
            nxt = edge["to"]
            if nxt in visited:
                continue
            next_trail = trail + [edge]
            if nxt in targets:
                key = tuple([next_trail[0]["from"]] +
                            [e["to"] for e in next_trail])
                paths.setdefault(key, next_trail)
                continue
            walk(nxt, visited | {nxt}, next_trail, depth + 1)

    for entry in graph["entries"]:
        if entry in nodes:
            walk(entry, {entry}, [], 1)

    results = []
    for trail in paths.values():
        sev = "INFO"
        for edge in trail:
            if SEV_RANK.get(edge["severity"], 9) < SEV_RANK.get(sev, 9):
                sev = edge["severity"]
        confidence = ("confirmed"
                      if all(e.get("confidence") == "confirmed" for e in trail)
                      else "candidate")
        edge_statuses = {e.get("status") for e in trail}
        path_status = ("inferred" if "inferred" in edge_statuses
                       else "observed" if edge_statuses == {"observed"}
                       else "theoretical")
        start = trail[0]["from"]
        end = trail[-1]["to"]
        results.append({
            "nodes": [{"id": start, "kind": nodes[start]["kind"],
                       "label": nodes[start]["label"]}] +
                     [{"id": e["to"], "kind": nodes[e["to"]]["kind"],
                       "label": nodes[e["to"]]["label"]} for e in trail],
            "edges": trail,
            "severity": sev,
            "confidence": confidence,
            "status": path_status,
            "findings": sorted({e.get("finding") for e in trail
                                if e.get("finding") and e.get("finding") != "inferred"}),
            "length": len(trail),
        })

    results = [p for p in results
               if not (p["severity"] == "INFO" and p["length"] <= 2)]
    results.sort(key=lambda p: (SEV_RANK.get(p["severity"], 9),
                                CONF_RANK.get(p["confidence"], 9),
                                p["length"]))
    return results[:limit]


def analyze(findings, external=None):
    graph = build(findings, external)
    graph["paths"] = find_paths(graph)
    return graph


def phase_coverage(graph, selected_modules=None):
    """Return per-phase coverage rows for the graph and selected modules."""
    selected_phases = set()
    for module in selected_modules or []:
        selected_phases.add(MODULE_PHASE.get(str(module).lower(), "initial_access"))
    rows = []
    for phase in PHASES:
        edges = [e for e in graph.get("edges", []) if e.get("phase") == phase]
        observed = sum(1 for e in edges if e.get("status") == "observed")
        theoretical = sum(1 for e in edges if e.get("status") == "theoretical")
        inferred = sum(1 for e in edges if e.get("status") == "inferred")
        selected = phase in selected_phases
        if observed:
            status = "covered"
        elif selected:
            status = "gap"
        elif edges:
            status = "theory-only"
        else:
            status = "untested"
        rows.append({
            "phase": phase,
            "operator": OPERATOR_BY_PHASE.get(phase, "Exploiter"),
            "selected": selected,
            "observed": observed,
            "theoretical": theoretical,
            "inferred": inferred,
            "status": status,
        })
    return rows


def render_phase_section(graph, selected_modules=None):
    rows = phase_coverage(graph, selected_modules)
    lines = ["## Phase Coverage", "",
             "> Kill-chain phase coverage from selected modules and graph "
             "evidence. `gap` means a selected module maps to the phase but "
             "there is no observed edge; `theory-only` means only inferred/"
             "theoretical edges exist.", "",
             "| Phase | Operator | Selected | Observed | Theoretical | Inferred | Status |",
             "|---|---|---|---|---|---|---|"]
    for row in rows:
        lines.append(
            f"| {row['phase']} | {row['operator']} | "
            f"{'yes' if row['selected'] else 'no'} | {row['observed']} | "
            f"{row['theoretical']} | {row['inferred']} | {row['status']} |")
    counts = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    lines += ["", "**Phase summary:** " + ", ".join(
        f"{key}={value}" for key, value in sorted(counts.items())), ""]
    return "\n".join(lines)


def render_report_section(paths):
    lines = ["## Inferred Attack Paths", "",
             "> Graph reasoning over findings, not a new vulnerability. "
             "Every edge cites a finding; inferred connectors are labelled.",
             ""]
    if not paths:
        lines += ["No multi-step paths were inferred.", ""]
        return "\n".join(lines)
    lines += ["| # | Path | Worst severity | Confidence | Status |",
              "|---|---|---|---|---|"]
    for i, path in enumerate(paths, 1):
        chain = " -> ".join(n["label"] for n in path["nodes"])
        lines.append(f"| {i} | {chain} | {path['severity']} "
                     f"| {path['confidence']} | {path.get('status', 'theoretical')} |")
    lines += ["", "### Path evidence", ""]
    for i, path in enumerate(paths[:10], 1):
        lines.append(f"**Path {i}:** {path['severity']} / "
                     f"{path['confidence']}")
        for edge in path["edges"]:
            status = edge.get("status") or (
                "inferred" if edge.get("inferred") else "theoretical")
            source = "inferred" if edge.get("inferred") else edge.get("finding")
            lines.append(f"- `{edge['from']}` -> `{edge['to']}` "
                         f"({edge['action']}; {status}; {source})")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    findings = json.loads(open(sys.argv[1]).read()) if len(sys.argv) > 1 else []
    external = load_external(sys.argv[2]) if len(sys.argv) > 2 else None
    graph = analyze(findings, external)
    print(json.dumps(graph["paths"], indent=2))
