#!/usr/bin/env python3
"""openapi_drive.py - schema-driven OpenAPI authorization testing.

Turns an OpenAPI 3.x spec into testable operations: path params, required query
params and a minimal JSON body are generated from the schema. Protected
operations (a security requirement is present) are driven with owner, tester and
anonymous identities; a tester/anonymous response that is JSON-equivalent to the
owner baseline is BOLA/BFLA/auth-bypass.

Config (--openapi openapi.json):

{
  "confirm": true,
  "spec": "https://target/openapi.json",
  "base_url": "https://target",
  "allow_state_change": false,
  "path_params": {"id": "1"},
  "max_operations": 50
}

Identities come from --identities and support headers, cookies, path_vars,
query and body_vars (see identity.py).
"""
import json
import re
from typing import List
from urllib.parse import urljoin

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

import identity

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []
ERRORS = re.compile(r"traceback|exception|stack trace|sqlstate|unhandled", re.I)


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "openapi_drive", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _load_spec(value):
    if value.startswith(("http://", "https://")):
        r = requests.get(value, timeout=20, verify=False)
        r.raise_for_status()
        text = r.text
    else:
        with open(value) as fh:
            text = fh.read()
    try:
        return json.loads(text)
    except ValueError:
        try:
            import yaml
        except Exception as exc:  # noqa: BLE001
            raise ValueError("spec is not JSON and PyYAML is unavailable") from exc
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            raise ValueError("OpenAPI spec did not parse to an object")
        return data


def _ref(spec, obj):
    seen = 0
    while isinstance(obj, dict) and "$ref" in obj and seen < 12:
        ref = obj["$ref"]
        seen += 1
        if not ref.startswith("#/"):
            return {}
        cur = spec
        for part in ref[2:].split("/"):
            cur = cur.get(part, {})
        obj = cur
    return obj or {}


def _default(spec, schema):
    schema = _ref(spec, schema or {})
    if "const" in schema:
        return schema["const"]
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    for key in ("oneOf", "anyOf", "allOf"):
        options = schema.get(key)
        if isinstance(options, list) and options:
            if key == "allOf":
                merged = {}
                for option in options:
                    value = _default(spec, option)
                    if isinstance(value, dict):
                        merged.update(value)
                return merged
            return _default(spec, options[0])
    t = schema.get("type")
    if isinstance(t, list):
        t = next((item for item in t if item != "null"), None)
    if t == "string":
        return "test"
    if t == "integer":
        return 1
    if t == "number":
        return 1.0
    if t == "boolean":
        return False
    if t == "array":
        return []
    if t == "object":
        props = schema.get("properties") or {}
        required = schema.get("required") or list(props)[:2]
        return {k: _default(spec, props[k]) for k in required if k in props}
    return None


def _ops(spec):
    for path, item in (spec.get("paths") or {}).items():
        for method in ("get", "post", "put", "patch", "delete"):
            if method in item:
                yield method.upper(), path, item[method], item


def _build(spec, cfg, path, op, item):
    p = path
    query = {}
    params = list(item.get("parameters") or []) + list(op.get("parameters") or [])
    for prm in params:
        prm = _ref(spec, prm)
        name, loc = prm.get("name"), prm.get("in")
        schema = prm.get("schema") or {}
        if loc == "path":
            val = cfg.get("path_params", {}).get(name, _default(spec, schema))
            p = p.replace("{" + str(name) + "}", str(val))
        elif loc == "query" and prm.get("required"):
            query[name] = _default(spec, schema)
    if identity.unresolved(p):
        return None, None
    body = None
    rb = _ref(spec, op.get("requestBody") or {})
    content = (rb.get("content") or {}).get("application/json")
    if content:
        body = _default(spec, content.get("schema") or {})
    return p, {"query": query, "body": body}


def _call(base, method, path, extra, ident, auth_token=None):
    path = identity.path(path, ident)
    if identity.unresolved(path):
        return None
    url = path if path.startswith(("http://", "https://")) else urljoin(base, path)
    headers = identity.headers(ident)
    if auth_token:
        headers.setdefault("Authorization", f"Bearer {auth_token}")
    kwargs = {"timeout": 15, "verify": False, "allow_redirects": False,
              "headers": headers}
    params = identity.query(extra.get("query"), ident)
    if params:
        kwargs["params"] = params
    if extra.get("body") is not None:
        kwargs["json"] = identity.body(extra["body"], ident)
    try:
        return requests.request(method, url, **kwargs)
    except Exception:  # noqa: BLE001
        return None


def _ok(r):
    return r is not None and 200 <= r.status_code < 300


def _is_json(r):
    if r is None:
        return False
    if "json" in r.headers.get("Content-Type", "").lower():
        return True
    try:
        r.json()
        return len(r.text or "") > 0
    except Exception:  # noqa: BLE001
        return False


def _json_eq(a, b):
    try:
        return a.json() == b.json()
    except Exception:  # noqa: BLE001
        return False


def run(targets: List[str], auth_token: str = None, identities: str = None,
        openapi: str = None):
    if not openapi:
        print("[SKIP] openapi_drive: no --openapi config", flush=True)
        return []
    try:
        with open(openapi) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] openapi_drive: cannot read config: {e}", flush=True)
        return []
    if cfg.get("confirm") is not True:
        print("[REFUSE] openapi_drive: confirm is not true", flush=True)
        return []
    if not identities:
        print("[REFUSE] openapi_drive: identities are required", flush=True)
        return []

    try:
        spec = _load_spec(cfg.get("spec") or openapi)
        idents = identity.identities(identities)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] openapi_drive: {e}", flush=True)
        return []

    owner, tester = idents.get("owner"), idents.get("tester")
    if not owner:
        print("[REFUSE] openapi_drive: identities need an 'owner'", flush=True)
        return []

    allow = cfg.get("allow_state_change") is True
    cap = min(int(cfg.get("max_operations", 50)), 500)
    global_security = spec.get("security") or []
    base = targets[0] if targets else cfg.get("base_url")
    if not base:
        print("[ERROR] openapi_drive: no target/base_url", flush=True)
        return []

    ok, why = probe_reachable(requests.Session(), base)
    if not ok:
        unreachable_report(__name__, base, why)
        return []

    count = 0
    for method, path, op, item in _ops(spec):
        if count >= cap:
            break
        security = op.get("security", global_security)
        if not security:
            continue
        if method not in ("GET", "HEAD", "OPTIONS") and not allow:
            print(f"[SKIP] openapi_drive: {method} {path} needs allow_state_change",
                  flush=True)
            continue
        p, extra = _build(spec, cfg, path, op, item)
        if not p:
            continue
        count += 1
        url = urljoin(base, p)
        label = f"{method} {path}"

        base_r = _call(base, method, p, extra, owner, auth_token)
        if not _ok(base_r):
            print(f"[skip] openapi_drive: {label}: baseline not 2xx "
                  f"({getattr(base_r, 'status_code', None)})", flush=True)
            continue

        t_r = None
        if tester:
            t_r = _call(base, method, p, extra, tester, auth_token)
            if _ok(t_r) and _is_json(base_r) and _json_eq(base_r, t_r):
                finding("CRITICAL", f"Cross-identity access (BOLA/BFLA): {label}",
                        url, "tester received the owner baseline JSON",
                        t_r.text[:300])

        a_r = _call(base, method, p, extra, None, auth_token)
        if _ok(a_r) and _is_json(base_r) and _json_eq(base_r, a_r):
            finding("CRITICAL", f"Unauthenticated access: {label}", url,
                    "anonymous request returned the owner baseline JSON",
                    a_r.text[:300])

        for r, who in ((base_r, "owner"), (t_r if tester else None, "tester"),
                       (a_r, "anon")):
            if r is not None and r.status_code >= 500 and ERRORS.search(r.text or ""):
                finding("HIGH", f"Unhandled input on {label} ({who})", url,
                        f"status {r.status_code}", (r.text or "")[:300])
                break

    print(f"[i] openapi_drive: tested {count} protected operation(s)", flush=True)
    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
