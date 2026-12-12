#!/usr/bin/env python3
"""findings.py - canonical finding model.

A finding is more than a title and a URL. This module gives every result:

  id           stable short identifier (F-xxxxxxxx)
  fingerprint  hash of module + class + method + path + param
  class        vulnerability family (access-control, sqli, xss, ...)
  method/path/param
  request      {method, url, identity?}
  response     {status?, excerpt}
  confidence   "confirmed" | "candidate"

Deduplication is by fingerprint, so ten SQLi payloads against the same
parameter become one finding with merged evidence, while two different
parameters on the same path stay separate.
"""
import hashlib
import re

import corpus
import knowledge
import provenance
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlparse

SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

CLASS_PATTERNS = [
    ("access-control", r"\b(BOLA|IDOR|cross-account|cross-identity|object-level|"
                       r"path idor|privilege escalation|BFLA)\b"),
    ("auth-bypass", r"auth(?:entication)? bypass|unauthenticated access|"
                    r"anonymous access|2fa flow skip"),
    ("jwt", r"\bjwt\b|alg=none|token accepted|weak hmac"),
    ("sqli", r"sql injection|nosql"),
    ("xss", r"\bxss\b|cross-site scripting"),
    ("ssrf", r"\bssrf\b|server-side request"),
    ("mass-assignment", r"mass.assign"),
    ("path-traversal", r"traversal|\blfi\b|file read|wp-config backup"),
    ("cors", r"\bcors\b"),
    ("race", r"\brace\b|toctou|double.spend"),
    ("defi-slippage", r"min.?out|slippage|amountOutMin|minimumOut"),
    ("defi-oracle", r"oracle|latestRoundData|stale price|price feed"),
    ("defi-accounting", r"first.depositor|share (?:inflation|accounting)|"
                        r"donation|requested.*received|reward rate|"
                        r"round(?:ing|s) (?:in|against)|convertToShares|"
                        r"convertToAssets|transfer fee"),
    ("defi-init", r"initializer|front.run init|init_if_needed|initialize"),
    ("solana-account", r"\bpda\b|unchecked account|zeroed account|accountinfo|"
                       r"has_one|seeds\s*="),
    ("defi-access-control", r"pause|permissionless crank|\bcrank\b|"
                            r"has_one|position/pool|token account"),
    ("token-2022", r"token.?2022|transfer_checked"),
    ("command-injection", r"command injection|shell injection|os command"),
    ("dependency-confusion", r"dependency confusion|unregistered package"),
    ("cloud-identity", r"directory user enumeration|application inventory|"
                       r"guest invitation|role assignments readable|entra token"),
    ("exposure", r"exposed|accessible|leak|disclosure|backup|debug\.log|"
                 r"readme exposed|directory listing|metrics exposed"),
    ("open-redirect", r"open redirect"),
    ("crlf", r"crlf|response splitting"),
    ("misconfig", r"missing|misconfig|header|actuator|xml-rpc"),
    ("vulnerable-component", r"known vulnerable component|CVE-\d{4}-\d+"),
]

METHOD_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)", re.I)
TITLE_PARAM_RE = re.compile(r":\s*([A-Za-z_$][\w$]*)\s*$")

CONFIRMED_MODULES = {"authz", "graphql_authz", "idor", "jwt_audit",
                     "openapi_drive", "race_engine", "flow_engine"}
CONFIRMED_HINTS = re.compile(
    r"error-based|baseline-equivalent|echo|accepted after alg=none|"
    r"returned baseline|confirmed", re.I)


def _class(f):
    blob = f"{f.get('title', '')} {f.get('detail', '')}"
    for name, pattern in CLASS_PATTERNS:
        if re.search(pattern, blob, re.I):
            return name
    return str(f.get("module") or "unknown")


def _method(f):
    req = f.get("request") or {}
    value = str(req.get("method") or f.get("method") or "").upper()
    if value in METHODS:
        return value
    m = METHOD_RE.match(str(f.get("title") or ""))
    return m.group(1).upper() if m else "GET"


def _path(f):
    req = f.get("request") or {}
    candidates = [f.get("path"), req.get("path"), f.get("url"), req.get("url")]
    for value in candidates:
        if not value:
            continue
        text = str(value)
        if text.startswith(("http://", "https://")):
            return urlparse(text).path or "/"
        if text.startswith("/"):
            return urlparse(text).path or "/"
    m = METHOD_RE.match(str(f.get("title") or ""))
    return (m.group(2).split("?")[0] if m else "/")


def _param(f):
    if f.get("param"):
        return str(f["param"])
    m = TITLE_PARAM_RE.search(str(f.get("title") or ""))
    if m:
        return m.group(1)
    url = str(f.get("url") or "")
    names = [k for k, _v in parse_qsl(urlparse(url).query, keep_blank_values=True)]
    return names[0] if len(names) == 1 else None


def _confidence(f):
    if f.get("confidence") in ("confirmed", "candidate"):
        return f["confidence"]
    module = str(f.get("module") or "")
    blob = f"{f.get('title', '')} {f.get('evidence', '')}"
    if module in CONFIRMED_MODULES:
        return "confirmed"
    if module == "coverage_fuzz" and "mass-assignment" in blob.lower():
        return "confirmed"
    if CONFIRMED_HINTS.search(blob):
        return "confirmed"
    return "candidate"


def fingerprint(f):
    # Module is deliberately excluded: the same object/class found by two
    # modules (e.g. metrics from creds and path_probe) is one finding.
    parts = [
        _class(f),
        _method(f),
        corpus.normalize_path(_path(f)).lower(),
        str(_param(f) or ""),
    ]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def normalize(f):
    out = dict(f)
    sev = str(out.get("severity") or "INFO").upper()
    out["severity"] = sev if sev in SEV_RANK else "INFO"
    out["module"] = str(out.get("module") or "unknown")
    out["class"] = _class(out)
    out["method"] = _method(out)
    out["path"] = _path(out)
    out["endpoint"] = corpus.endpoint_key(
        out["method"], out.get("url") or out["path"])
    out["param"] = _param(out)
    out["confidence"] = _confidence(out)
    out["provenance"] = provenance.classify(out)
    knowledge.annotate(out)

    request = dict(out.get("request") or {})
    request.setdefault("method", out["method"])
    request.setdefault("url", out.get("url", ""))
    out["request"] = request

    response = dict(out.get("response") or {})
    response.setdefault("status", out.get("status"))
    response.setdefault("excerpt", str(out.get("evidence") or "")[:300])
    out["response"] = response

    out["fingerprint"] = out.get("fingerprint") or fingerprint(out)
    out["id"] = out.get("id") or f"F-{out['fingerprint'][:8]}"
    out.setdefault("seen_at", datetime.now(timezone.utc).isoformat())
    return out


def _merge(a, b):
    """Merge b into a, keeping the worst severity and the best proof."""
    old_rank = SEV_RANK[a["severity"]]
    sev_up = SEV_RANK[b["severity"]] < old_rank
    conf_up = (b["confidence"] == "confirmed"
               and a.get("confidence") != "confirmed")
    if sev_up:
        a["severity"] = b["severity"]
    if conf_up:
        a["confidence"] = "confirmed"
    # When b strengthens the finding, its title/detail describe the stronger
    # proof. Keep a's weaker wording only when b is not at least as severe.
    if b.get("title") and (sev_up or
                           (conf_up and SEV_RANK[b["severity"]] <= old_rank)):
        a["title"] = b["title"]
        if b.get("detail"):
            a["detail"] = b["detail"]
    a["provenance"] = provenance.strongest(a.get("provenance"),
                                          b.get("provenance"))
    evidence = [str(a.get("evidence") or "").strip(),
                str(b.get("evidence") or "").strip()]
    unique = []
    for item in evidence:
        if item and item not in unique:
            unique.append(item)
    a["evidence"] = "\n---\n".join(unique)[:1200]
    if not a.get("detail") and b.get("detail"):
        a["detail"] = b["detail"]
    modules = list(a.get("modules") or [a.get("module")])
    if b.get("module") and b["module"] not in modules:
        modules.append(b["module"])
    a["modules"] = modules
    urls = list(a.get("related_urls") or [])
    for u in [a.get("url"), b.get("url")]:
        if u and u not in urls:
            urls.append(u)
    if len(urls) > 1:
        a["related_urls"] = urls[:20]
    identities = list(a.get("identities") or [])
    for identity in [a.get("identity"), b.get("identity"),
                     (a.get("request") or {}).get("identity"),
                     (b.get("request") or {}).get("identity")]:
        if identity and identity not in identities:
            identities.append(identity)
    if identities:
        a["identities"] = identities[:10]
    payloads = list(a.get("payloads") or [])
    for p in [a.get("payload"), b.get("payload")]:
        if p and p not in payloads:
            payloads.append(p)
    if len(payloads) > 1:
        a["payloads"] = payloads[:10]
    return a


def finalize(findings):
    """Normalize + deduplicate, then sort by severity and title."""
    merged = {}
    for raw in findings:
        f = normalize(raw)
        key = f["fingerprint"]
        if key in merged:
            merged[key] = _merge(merged[key], f)
        else:
            merged[key] = f
    # Discovery output must not duplicate a real finding on the same endpoint.
    strong = {(f["method"], f["path"]) for f in merged.values()
              if f.get("module") != "path_probe"
              and SEV_RANK.get(f["severity"], 9) <= SEV_RANK["MEDIUM"]}
    final = [f for f in merged.values()
             if not (f.get("module") == "path_probe"
                     and (f["method"], f["path"]) in strong)]
    return sorted(final,
                  key=lambda f: (SEV_RANK[f["severity"]], f["title"], f["id"]))
