#!/usr/bin/env python3
"""cloud_identity.py - read-only Entra/Graph identity inventory.

ROADtools-inspired: enumerate what a token can see, then flag over-permission
and permissive tenant settings. GET only. No writes, no credential use beyond
the supplied token, no user data dumped (counts only).

Config (--cloud-id cloud.json):

{
  "confirm": true,
  "allow_read_only": true,
  "base": "https://graph.microsoft.com/v1.0",
  "allow_hosts": ["graph.microsoft.com"],
  "token_env": "GRAPH_TOKEN",
  "max_items": 5,
  "checks": ["organization", "users", "groups", "applications",
             "servicePrincipals", "roleManagement/directory/roleAssignments",
             "policies/authorizationPolicy"]
}
"""
import json
import os
from typing import List
from urllib.parse import urljoin, urlparse

import requests

FINDINGS = []
_SEEN = set()
DEFAULT_HOSTS = {"graph.microsoft.com", "management.azure.com"}


def finding(severity, title, url, detail="", evidence="", confidence="candidate"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "cloud_id", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:400],
         "confidence": confidence}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _count(doc):
    if isinstance(doc, dict) and isinstance(doc.get("value"), list):
        return len(doc["value"])
    if isinstance(doc, list):
        return len(doc)
    return 1 if doc else 0


def _host_allowed(url, allowed):
    host = (urlparse(url).hostname or "").lower()
    return host in {h.lower() for h in allowed}


def run(targets: List[str], cloud_id: str = None, auth_token: str = None):
    if not cloud_id:
        print("[SKIP] cloud_id: no --cloud-id config", flush=True)
        return []
    try:
        cfg = json.load(open(cloud_id))
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] cloud_id: cannot read config: {exc}", flush=True)
        return []
    if cfg.get("confirm") is not True or cfg.get("allow_read_only") is not True:
        print("[REFUSE] cloud_id: confirm and allow_read_only must be true",
              flush=True)
        return []

    token = (os.environ.get(cfg.get("token_env") or "GRAPH_TOKEN")
             or cfg.get("token") or auth_token)
    if not token:
        print("[SKIP] cloud_id: no token in config or environment", flush=True)
        return []

    base = str(cfg.get("base") or "https://graph.microsoft.com/v1.0").rstrip("/") + "/"
    allowed = set(cfg.get("allow_hosts") or DEFAULT_HOSTS)
    checks = cfg.get("checks") or [
        "organization", "users", "groups", "applications",
        "servicePrincipals", "roleManagement/directory/roleAssignments",
        "policies/authorizationPolicy",
    ]
    session = requests.Session()
    session.headers.update({
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)",
    })

    visible = {}
    for check in checks:
        path = str(check).lstrip("/")
        url = urljoin(base, path)
        if not _host_allowed(url, allowed):
            print(f"[skip] cloud_id: host not allowed: {url}", flush=True)
            continue
        try:
            resp = session.get(url, timeout=20, verify=False)
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] cloud_id: {path}: {exc}", flush=True)
            continue
        if resp.status_code in (401, 403):
            print(f"[*] cloud_id: {path}: denied ({resp.status_code})", flush=True)
            continue
        if resp.status_code >= 400:
            continue
        try:
            doc = resp.json()
        except Exception:  # noqa: BLE001
            doc = {}
        count = _count(doc)
        visible[path] = {"status": resp.status_code, "count": count}
        print(f"[*] cloud_id: {path}: {resp.status_code} ({count} items)",
              flush=True)

        if path == "organization":
            org = (doc.get("value") or [{}])[0] if isinstance(doc, dict) else {}
            tenant = org.get("id") or ""
            name = org.get("displayName") or ""
            if tenant or name:
                finding("INFO", "Entra token valid for tenant", url,
                        f"tenant={name or '(unnamed)'} id={tenant or '(hidden)'}",
                        "organization endpoint returned tenant metadata",
                        confidence="confirmed")
        elif path == "users" and count >= 2:
            finding("MEDIUM", "Directory user enumeration permitted", url,
                    f"token can list users ({count} returned, not dumped)",
                    "GET users returned a directory page; verify least privilege")
        elif path in ("applications", "servicePrincipals") and count:
            finding("MEDIUM", "Application inventory readable by token", url,
                    f"{path} returned {count} object(s)",
                    "application/service principal metadata exposed to this token")
        elif path == "roleManagement/directory/roleAssignments" and count:
            finding("LOW", "Directory role assignments readable", url,
                    f"{count} role assignment(s) returned",
                    "metadata only; no role changes attempted")
        elif path == "policies/authorizationPolicy":
            policy = (doc.get("value") or [{}])[0] if isinstance(doc, dict) else {}
            if str(policy.get("allowInvitesFrom", "")).lower() == "everyone":
                finding("MEDIUM", "Guest invitation policy is permissive", url,
                        f"allowInvitesFrom={policy.get('allowInvitesFrom')}",
                        "external guests can be invited; confirm business intent")

    if not visible:
        print("[skip] cloud_id: no readable endpoints (check token/scope)",
              flush=True)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run([], sys.argv[1] if len(sys.argv) > 1 else None))
