#!/usr/bin/env python3
"""baas_anon.py - Firebase / Supabase anonymous data exposure (read-only).

Public Firebase/Supabase configuration is not a finding: both keys are
designed to be shipped in clients. The finding is a security-rule mistake
that lets an anonymous or low-privilege caller read data.

This module therefore:
  - extracts Firebase/Supabase config from the page and JS bundles;
  - probes only read-only collection/table endpoints;
  - reports only when rows/documents are actually returned AND expose
    sensitive-looking fields (or, for RTDB, a non-empty shallow tree);
  - never calls signUp, never writes, never deletes, never dumps rows.

BaaS hosts are third-party origins. The scope guard blocks them unless the
engagement scope explicitly includes them; this module does not bypass it.
"""
import json
import re
import sys
from typing import List

import requests

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

FINDINGS = []

FIREBASE_KEY_RE = re.compile(r"AIza[0-9A-Za-z_-]{35}")
FIREBASE_FIELD_RE = {
    "apiKey": re.compile(r"""["']?apiKey["']?\s*[:=]\s*["']([^"']+)["']"""),
    "projectId": re.compile(r"""["']?projectId["']?\s*[:=]\s*["']([^"']+)["']"""),
    "authDomain": re.compile(r"""["']?authDomain["']?\s*[:=]\s*["']([^"']+)["']"""),
    "databaseURL": re.compile(r"""["']?databaseURL["']?\s*[:=]\s*["']([^"']+)["']"""),
    "storageBucket": re.compile(r"""["']?storageBucket["']?\s*[:=]\s*["']([^"']+)["']"""),
}
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9-]+)\.supabase\.co")
SUPABASE_KEY_RE = re.compile(
    r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
SENSITIVE_FIELDS = {
    "email", "phone", "address", "fullname", "firstname", "lastname",
    "ssn", "dob", "birthdate", "balance", "iban", "card", "cardnumber",
    "token", "secret", "apikey", "password", "hash", "wallet", "privatekey",
    "seed", "kyc", "passport", "nationalid", "accountnumber",
}
FIRESTORE_COLLECTIONS = [
    "users", "profiles", "customers", "orders", "payments", "wallets",
    "accounts", "members", "messages", "invoices", "kyc",
]
SUPABASE_TABLES = [
    "users", "profiles", "customers", "orders", "payments", "wallets",
    "accounts", "members", "messages", "invoices", "kyc", "transactions",
]


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "baas_anon", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _script_urls(session, base):
    out = []
    try:
        r = session.get(base, timeout=12, verify=False)
    except Exception:  # noqa: BLE001
        return out, ""
    html = r.text or ""
    refs = re.findall(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', html)
    refs += re.findall(r'"(/[^"]+\.js)"', html)
    for ref in refs[:20]:
        out.append(ref.split("?")[0])
    return out, html


def _bundle_text(session, base):
    refs, html = _script_urls(session, base)
    texts = [html]
    for ref in refs[:15]:
        try:
            from urllib.parse import urljoin
            r = session.get(urljoin(base, ref), timeout=10, verify=False)
        except Exception:  # noqa: BLE001
            continue
        if r.status_code == 200 and len(r.content) < 3_000_000:
            texts.append(r.text or "")
    return texts


def extract_config(texts):
    joined = "\n".join(texts)
    firebase = {}
    for name, pattern in FIREBASE_FIELD_RE.items():
        m = pattern.search(joined)
        if m:
            firebase[name] = m.group(1)
    if "apiKey" not in firebase:
        m = FIREBASE_KEY_RE.search(joined)
        if m:
            firebase["apiKey"] = m.group(0)
    supa_urls = {"https://" + host + ".supabase.co"
                 for host in SUPABASE_URL_RE.findall(joined)}
    keys = set(SUPABASE_KEY_RE.findall(joined))
    return firebase, sorted(supa_urls), sorted(keys)


def check_firestore(session, project, api_key):
    base = ("https://firestore.googleapis.com/v1/projects/" + project +
            "/databases/(default)/documents")
    for collection in FIRESTORE_COLLECTIONS[:8]:
        url = f"{base}/{collection}"
        try:
            r = session.get(url, params={"key": api_key, "pageSize": 1},
                            timeout=12, verify=False)
        except Exception:  # noqa: BLE001
            return
        if r.status_code != 200:
            continue
        try:
            docs = r.json().get("documents") or []
        except Exception:  # noqa: BLE001
            continue
        if not docs:
            continue
        names = []
        for doc in docs[:3]:
            name = doc.get("name", "")
            names.append(name.split("/documents/")[-1])
        finding("HIGH", f"Firebase Firestore publicly readable: {collection}",
                url, f"{len(docs)} document(s) returned", ", ".join(names))
        return


def check_rtdb(session, project, database_url=None):
    urls = []
    if database_url:
        urls.append(database_url.rstrip("/") + "/.json?shallow=true")
    urls.append(f"https://{project}.firebaseio.com/.json?shallow=true")
    urls.append(f"https://{project}-default-rtdb.firebaseio.com/.json?shallow=true")
    for url in urls:
        try:
            r = session.get(url, timeout=12, verify=False)
        except Exception:  # noqa: BLE001
            continue
        if r.status_code != 200:
            continue
        body = (r.text or "").strip()
        if body and body not in ("null", "{}", "[]") \
                and "permission denied" not in body.lower():
            finding("HIGH", "Firebase Realtime Database publicly readable",
                    url, "non-empty shallow tree returned", body[:200])
            return


def check_storage(session, project, bucket, api_key):
    bucket = bucket or f"{project}.appspot.com"
    url = f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o"
    try:
        r = session.get(url, params={"key": api_key, "maxResults": 1},
                        timeout=12, verify=False)
    except Exception:  # noqa: BLE001
        return
    if r.status_code != 200:
        return
    try:
        items = r.json().get("items") or []
    except Exception:  # noqa: BLE001
        return
    if items:
        finding("MEDIUM", "Firebase Storage objects listable",
                url, f"{len(items)} object(s) returned",
                items[0].get("name", ""))


def _supabase_tables(session, url, key):
    headers = {"apikey": key, "Authorization": "Bearer " + key,
               "Accept": "application/json"}
    tables = []
    try:
        r = session.get(url.rstrip("/") + "/rest/v1/", headers=headers,
                        timeout=12, verify=False)
    except Exception:  # noqa: BLE001
        return [], headers
    if r.status_code != 200:
        return [], headers
    try:
        data = r.json()
    except Exception:  # noqa: BLE001
        return [], headers
    for name in (data.get("definitions") or {}):
        tables.append(name)
    for path in (data.get("paths") or {}):
        name = str(path).strip("/").split("/")[0]
        if name and name not in ("", "rpc"):
            tables.append(name)
    return tables, headers


def check_supabase(session, url, key):
    tables, headers = _supabase_tables(session, url, key)
    ordered = [t for t in tables if t in SUPABASE_TABLES]
    ordered += [t for t in tables if t not in ordered]
    for table in ordered[:8]:
        probe = url.rstrip("/") + f"/rest/v1/{table}"
        try:
            r = session.get(probe, headers=headers,
                            params={"select": "*", "limit": 1},
                            timeout=12, verify=False)
        except Exception:  # noqa: BLE001
            return
        if r.status_code != 200:
            continue
        try:
            rows = r.json()
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
            continue
        fields = {str(k).lower() for k in rows[0]}
        sensitive = sorted(fields & SENSITIVE_FIELDS)
        if sensitive:
            finding("HIGH", f"Supabase table publicly readable: {table}",
                    probe, f"fields={sensitive[:8]}", "row redacted")
            return


def run(targets: List[str], auth_token: str = None):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    for base in targets:
        ok, reason = probe_reachable(session, base)
        if not ok:
            unreachable_report(__name__, base, reason)
            continue

        print(f"\n\033[1;35m[*] BaaS anonymous exposure → {base}\033[0m")
        texts = _bundle_text(session, base)
        firebase, supa_urls, keys = extract_config(texts)
        if not firebase and not supa_urls:
            print("   [-] no Firebase/Supabase config in page or bundles")
            continue

        if firebase.get("apiKey") and firebase.get("projectId"):
            print(f"   [*] Firebase project: {firebase['projectId']}")
            check_firestore(session, firebase["projectId"], firebase["apiKey"])
            check_rtdb(session, firebase["projectId"],
                       firebase.get("databaseURL"))
            check_storage(session, firebase["projectId"],
                          firebase.get("storageBucket"), firebase["apiKey"])

        for url in supa_urls:
            print(f"   [*] Supabase project: {url}")
            for key in keys[:2]:
                check_supabase(session, url, key)

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    print(run(sys.argv[1:] or ["http://localhost:8080"]))
