#!/usr/bin/env python3
"""dependency_confusion.py - find private package names that are unclaimed.

Reads exposed manifests, extracts dependency names, and asks the public
registry whether each name exists. A 404 on a private-looking name is a
dependency-confusion candidate: an attacker may be able to register it.

Config (--dep-confusion dep.json):

{
  "confirm": true,
  "check_registries": true,
  "max_packages": 20,
  "manifests": [{"path": "/package.json"}],
  "npm_registry": "https://registry.npmjs.org",
  "pypi_registry": "https://pypi.org/pypi",
  "packagist_registry": "https://repo.packagist.org/p2"
}

Registry hosts must be in scope for the HTTP check to pass. If they are not,
the module reports what it could not verify rather than bypassing scope.
"""
import json
import re
from typing import List
from urllib.parse import quote, urljoin

import requests

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()
FINDINGS = []
_SEEN = set()
DEFAULT_MANIFESTS = ["/package.json", "/requirements.txt", "/composer.json",
                     "/Pipfile", "/.npmrc"]


def finding(severity, title, url, detail="", evidence="", confidence="candidate"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "dep_confusion", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:400],
         "confidence": confidence}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _fetch(session, base, path):
    url = path if str(path).startswith(("http://", "https://")) else urljoin(base, path)
    try:
        r = session.get(url, timeout=15, verify=False)
    except Exception:  # noqa: BLE001
        return None, url
    if r.status_code != 200 or not r.text:
        return None, url
    return r, url


def parse_manifest(text):
    """Return (ecosystem, [package names]) from a manifest body."""
    text = text or ""
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(text)
        except Exception:  # noqa: BLE001
            return None, []
        if isinstance(doc, dict):
            if "dependencies" in doc or "devDependencies" in doc:
                names = []
                for key in ("dependencies", "devDependencies",
                            "peerDependencies", "optionalDependencies"):
                    names.extend((doc.get(key) or {}).keys())
                return "npm", names
            if "require" in doc or "require-dev" in doc:
                names = []
                for key in ("require", "require-dev"):
                    for name in (doc.get(key) or {}).keys():
                        if name.startswith(("php", "ext-")):
                            continue
                        names.append(name)
                return "composer", names
    if re.search(r"^\s*(flask|django|requests|urllib3)\b", text, re.M) or \
            re.search(r"^[A-Za-z0-9_.-]+==", text, re.M):
        names = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith(("#", "-", "git+", "http")):
                continue
            m = re.match(r"([A-Za-z0-9_.-]+)", line)
            if m:
                names.append(m.group(1))
        return "pypi", names
    return None, []


def _looks_private(name, base):
    low = name.lower()
    host = (base.split("//", 1)[-1].split("/", 1)[0]
            .split(":", 1)[0].lower())
    labels = [p for p in host.split(".") if p not in ("www", "api", "app")]
    company = labels[-2] if len(labels) >= 2 else ""
    return (name.startswith("@") or "internal" in low or "corp" in low
            or "private" in low or (company and company in low))


def _registry_status(session, ecosystem, name, cfg):
    if ecosystem == "npm":
        base = cfg.get("npm_registry") or "https://registry.npmjs.org"
        url = base.rstrip("/") + "/" + quote(name, safe="@")
    elif ecosystem == "pypi":
        base = cfg.get("pypi_registry") or "https://pypi.org/pypi"
        url = base.rstrip("/") + "/" + quote(name, safe="") + "/json"
    elif ecosystem == "composer":
        base = cfg.get("packagist_registry") or "https://repo.packagist.org/p2"
        if "/" not in name:
            return None, ""
        vendor, package = name.split("/", 1)
        url = (base.rstrip("/") + "/" + quote(vendor, safe="") + "/"
               + quote(package, safe="") + ".json")
    else:
        return None, ""
    try:
        r = session.get(url, timeout=15, verify=False)
    except Exception as exc:  # noqa: BLE001
        return None, f"lookup failed: {exc}"
    return r.status_code, url


def run(targets: List[str], dep_confusion: str = None, auth_token: str = None):
    if not dep_confusion:
        print("[SKIP] dep_confusion: no --dep-confusion config", flush=True)
        return []
    try:
        cfg = json.load(open(dep_confusion))
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] dep_confusion: cannot read config: {exc}", flush=True)
        return []
    if cfg.get("confirm") is not True:
        print("[REFUSE] dep_confusion: confirm must be true", flush=True)
        return []
    manifests = cfg.get("manifests") or [{"path": p} for p in DEFAULT_MANIFESTS]
    check = cfg.get("check_registries") is not False
    limit = max(1, min(int(cfg.get("max_packages", 20)), 100))

    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    checked = 0
    for base in targets:
        ok, why = probe_reachable(session, base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue
        for spec in manifests:
            path = spec.get("path") if isinstance(spec, dict) else spec
            resp, manifest_url = _fetch(session, base, path)
            if not resp:
                continue
            ecosystem, names = parse_manifest(resp.text)
            if not names:
                continue
            unique = list(dict.fromkeys(names))
            print(f"[*] dep_confusion: {manifest_url}: {ecosystem} "
                  f"{len(unique)} package(s)", flush=True)
            for name in unique:
                if checked >= limit:
                    break
                checked += 1
                if not _looks_private(name, base):
                    continue
                if not check:
                    finding(
                        "MEDIUM",
                        f"Dependency confusion candidate (unverified): {name}",
                        manifest_url,
                        "private-looking package name in an exposed manifest; "
                        "registry ownership not checked",
                        f"{ecosystem} package: {name}",
                        confidence="candidate")
                    continue
                status, lookup_url = _registry_status(session, ecosystem, name, cfg)
                if status is None:
                    print(f"[skip] dep_confusion: {name}: {lookup_url}", flush=True)
                    continue
                if status == 404:
                    finding(
                        "HIGH",
                        f"Dependency confusion: unregistered package {name}",
                        manifest_url,
                        f"{ecosystem} registry returned 404 for the private "
                        f"package name; an attacker may register it",
                        f"package={name}\nlookup={lookup_url}\nhttp={status}",
                        confidence="candidate")
                elif status == 200:
                    print(f"[*] dep_confusion: {name}: public package exists "
                          f"(verify ownership)", flush=True)
                else:
                    print(f"[skip] dep_confusion: {name}: registry returned "
                          f"{status}", flush=True)
    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
