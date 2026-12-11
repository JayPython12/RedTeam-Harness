#!/usr/bin/env python3
"""object_factory.py - create-as-owner, access-as-tester object lifecycle tests.

Turns BOLA/IDOR from "you supply an object id" into an autonomous check:

  1. create an object as the owner and capture its id
  2. read it as the owner (baseline)
  3. read it as the tester  -> BOLA read
  4. read it anonymously    -> unauthenticated object access
  5. update it as tester    -> BOLA write
  6. delete it as tester    -> BOLA delete
  7. clean up as owner

Config (--objects objects.json):

{
  "confirm": true,
  "allow_state_change": true,
  "owner": "owner",
  "tester": "tester",
  "anonymous": true,
  "max_objects": 1,
  "create": {"method": "POST", "path": "/api/orders",
             "json": {"sku": "TEST", "qty": 1},
             "id_path": "id", "expect": [200, 201]},
  "read":   {"method": "GET", "path": "/api/orders/{id}"},
  "update": {"method": "PATCH", "path": "/api/orders/{id}",
             "json": {"qty": 2}},
  "delete": {"method": "DELETE", "path": "/api/orders/{id}"},
  "cleanup": true
}
"""
import json
import re
import secrets
from typing import List
from urllib.parse import urljoin

import requests

import identity
import signing
import ledger

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings()
FINDINGS = []
_SEEN = set()
METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
SUCCESS_CODES = set()
ID_KEYS = ("id", "_id", "uuid", "ID", "orderId", "objectId")


def finding(severity, title, url, detail="", evidence="", request=None,
            response=None, confidence="confirmed"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {"module": "objects", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500],
         "confidence": confidence}
    if request:
        f["request"] = request
    if response:
        f["response"] = response
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _session(ident):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    session.headers.update(identity.headers(ident))
    return session


def _sub(value, variables):
    if isinstance(value, dict):
        return {k: _sub(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_sub(v, variables) for v in value]
    if isinstance(value, str):
        for key, val in variables.items():
            value = value.replace("{" + key + "}", str(val))
    return value


def _get_path(data, dotted):
    current = data
    for part in str(dotted or "").split("."):
        if not part:
            continue
        if isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(current, dict):
            current = current.get(part)
        else:
            return None
        if current is None:
            return None
    return current


def _find_id(data):
    if isinstance(data, dict):
        for key in ID_KEYS:
            if data.get(key) not in (None, ""):
                return str(data[key])
        for value in data.values():
            found = _find_id(value)
            if found:
                return found
    elif isinstance(data, list):
        for item in data[:5]:
            found = _find_id(item)
            if found:
                return found
    return None


def extract_id(resp, id_path=None):
    if resp is None:
        return None
    try:
        doc = resp.json()
    except Exception:  # noqa: BLE001
        doc = None
    if doc is not None:
        if id_path:
            value = _get_path(doc, id_path)
            if value not in (None, ""):
                return str(value)
        found = _find_id(doc)
        if found:
            return found
    location = resp.headers.get("Location") or resp.headers.get("location")
    if location:
        tail = str(location).rstrip("/").rsplit("/", 1)[-1]
        if re.fullmatch(r"[\w.:-]{1,80}", tail):
            return tail
    m = re.search(r'"?(?:id|_id|uuid)"?\s*:\s*"?([\w.:-]{1,80})', resp.text or "")
    return m.group(1) if m else None


def _ok(resp, expect=None):
    if resp is None:
        return False
    if not 200 <= resp.status_code < 300:
        return False
    if expect and resp.status_code not in expect:
        return False
    if SUCCESS_CODES:
        try:
            return str(resp.json().get("code")) in SUCCESS_CODES
        except Exception:  # noqa: BLE001
            return False
    return True


def _is_json(resp):
    try:
        resp.json()
        return True
    except Exception:  # noqa: BLE001
        return False


def _json_eq(a, b):
    try:
        return a.json() == b.json()
    except Exception:  # noqa: BLE001
        return False


def _flatten(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from _flatten(item)
    elif isinstance(value, list):
        for item in value:
            yield from _flatten(item)
    else:
        yield value


def _body_present(body, resp):
    """True when every scalar from the update body appears in the response."""
    values = [v for v in _flatten(body or {}) if v not in (None, "", False)]
    if not values:
        return False
    text = resp.text or ""
    return all(str(v) in text for v in values)


def _request(session, spec, base, ident, variables, extra_headers=None):
    method = str(spec.get("method") or "GET").upper()
    if method not in METHODS:
        raise ValueError(f"unsupported method {method}")
    path = identity.path(str(spec.get("path") or "/"), ident)
    path = _sub(path, variables)
    url = path if path.startswith(("http://", "https://")) else urljoin(base, path)
    headers = dict(extra_headers or {})
    headers.update(spec.get("headers") or {})
    request = {"method": method, "url": url, "headers": headers}
    if "json" in spec:
        request["json"] = _sub(identity.body(spec["json"], ident), variables)
    elif "data" in spec:
        request["data"] = _sub(identity.body(spec["data"], ident), variables)

    if ident and ident.get("signer"):
        merged = {**ident,
                  "signer": {**(ident.get("signer") or {}),
                             **(spec.get("signer") or {})}}
        request = signing.sign_request(merged, request)

    kwargs = {"headers": request.get("headers") or {},
              "timeout": 20, "verify": False}
    if "json" in request:
        kwargs["json"] = request["json"]
    elif "data" in request:
        kwargs["data"] = request["data"]
    if request.get("params"):
        kwargs["params"] = request["params"]
    return session.request(method, request["url"], **kwargs), url, method


def run(targets: List[str], objects: str = None, identities: str = None,
        auth_token: str = None):
    if not objects:
        print("[SKIP] objects: no --objects config", flush=True)
        return []
    if not identities:
        print("[SKIP] objects: need --identities", flush=True)
        return []
    try:
        cfg = json.load(open(objects))
        idents = identity.identities(identities)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] objects: cannot read config: {exc}", flush=True)
        return []
    if cfg.get("confirm") is not True or cfg.get("allow_state_change") is not True:
        print("[REFUSE] objects: confirm and allow_state_change must be true",
              flush=True)
        return []
    SUCCESS_CODES.clear()
    SUCCESS_CODES.update(str(c) for c in (cfg.get("success_codes") or []))
    if not cfg.get("create") or not cfg.get("read"):
        print("[REFUSE] objects: create and read specs are required", flush=True)
        return []

    owner = idents.get(cfg.get("owner") or "owner")
    tester = idents.get(cfg.get("tester") or "tester")
    if not owner or not tester:
        print("[SKIP] objects: owner and tester identities are required",
              flush=True)
        return []
    if identity.headers(owner) == identity.headers(tester):
        print("[SKIP] objects: owner and tester headers are identical", flush=True)
        return []

    owner_sess = _session(owner)
    tester_sess = _session(tester)
    anon_sess = requests.Session()
    anon_sess.headers.update(
        {"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    create = cfg["create"]
    read = cfg["read"]
    update = cfg.get("update")
    delete = cfg.get("delete")
    cleanup = cfg.get("cleanup") is not False
    expect = create.get("expect")
    if isinstance(expect, int):
        expect = [expect]
    do_anonymous = cfg.get("anonymous") is not False
    read_public = cfg.get("read_public") is True
    delete_proof = cfg.get("delete_accept_is_proof") is True
    max_objects = max(1, min(int(cfg.get("max_objects", 1)), 5))

    for base in targets:
        ok, why = probe_reachable(owner_sess, base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue

        for _ in range(max_objects):
            rand = secrets.token_hex(3)
            variables = {"rand": rand}
            create_resp, create_url, create_method = _request(
                owner_sess, create, base, owner, variables)
            if not _ok(create_resp, expect):
                print(f"[skip] objects: create failed "
                      f"({getattr(create_resp, 'status_code', None)})", flush=True)
                continue
            object_id = extract_id(create_resp, create.get("id_path"))
            if not object_id:
                print("[skip] objects: created but no id found", flush=True)
                continue
            variables["id"] = object_id
            ledger.record(object_id, kind="object", source="created",
                          module="objects",
                          details={"create": create_url,
                                   "read": str(read.get("path") or "")})
            print(f"[*] objects: created {object_id}", flush=True)

            try:
                baseline, read_url, read_method = _request(
                    owner_sess, read, base, owner, variables)
                if not _ok(baseline):
                    print("[skip] objects: owner baseline read failed", flush=True)
                    continue

                if read_public:
                    tester_resp = None
                else:
                    tester_resp, _, _ = _request(
                        tester_sess, read, base, tester, variables)
                if tester_resp is not None and _ok(tester_resp):
                    if _is_json(baseline) and _json_eq(baseline, tester_resp):
                        finding(
                            "CRITICAL",
                            f"Cross-account read (BOLA): {read_method} {read_url}",
                            read_url,
                            "tester received the owner's object with an "
                            "equivalent JSON body",
                            tester_resp.text,
                            request={"method": read_method, "url": read_url,
                                     "identity": "tester"},
                            response={"status": tester_resp.status_code,
                                      "excerpt": (tester_resp.text or "")[:300]})
                    else:
                        finding(
                            "MEDIUM",
                            f"Cross-identity read without body match: {read_url}",
                            read_url,
                            "tester received 2xx but the body differs; verify",
                            tester_resp.text,
                            request={"method": read_method, "url": read_url,
                                     "identity": "tester"},
                            response={"status": tester_resp.status_code,
                                      "excerpt": (tester_resp.text or "")[:300]},
                            confidence="candidate")

                if do_anonymous and not read_public:
                    anon_resp, _, _ = _request(
                        anon_sess, read, base, None, variables)
                    if _ok(anon_resp) and _is_json(baseline) \
                            and _json_eq(baseline, anon_resp):
                        finding(
                            "CRITICAL",
                            f"Unauthenticated access to object: {read_url}",
                            read_url,
                            "anonymous request returned the owner's object",
                            anon_resp.text,
                            request={"method": read_method, "url": read_url,
                                     "identity": "anonymous"},
                            response={"status": anon_resp.status_code,
                                      "excerpt": (anon_resp.text or "")[:300]})

                if update:
                    upd_resp, upd_url, upd_method = _request(
                        tester_sess, update, base, tester, variables)
                    if _ok(upd_resp):
                        after, _, _ = _request(
                            owner_sess, read, base, owner, variables)
                        if _ok(after) and _is_json(baseline) and _is_json(after) \
                                and not _json_eq(baseline, after):
                            reflected = _body_present(update.get("json"), after)
                            finding(
                                "HIGH" if reflected else "MEDIUM",
                                f"Cross-account write (BOLA-write): "
                                f"{upd_method} {upd_url}",
                                upd_url,
                                "tester update was accepted and changed the "
                                "owner's object"
                                + ("" if reflected else " (verify manually)"),
                                upd_resp.text,
                                request={"method": upd_method, "url": upd_url,
                                         "identity": "tester"},
                                response={"status": upd_resp.status_code,
                                          "excerpt": (upd_resp.text or "")[:300]},
                                confidence="confirmed" if reflected else "candidate")

                if delete:
                    del_resp, del_url, del_method = _request(
                        tester_sess, delete, base, tester, variables)
                    print(f"[*] objects: tester delete -> HTTP "
                          f"{getattr(del_resp, 'status_code', None)}", flush=True)
                    if _ok(del_resp):
                        if delete_proof:
                            after_del = None
                        else:
                            after_del, _, _ = _request(
                                owner_sess, read, base, owner, variables)
                        if delete_proof or after_del.status_code in (401, 403, 404):
                            ledger.mark_deleted(object_id)
                            finding(
                                "HIGH",
                                f"Cross-account delete (BOLA-delete): "
                                f"{del_method} {del_url}",
                                del_url,
                                "tester deleted the owner's object",
                                del_resp.text,
                                request={"method": del_method, "url": del_url,
                                         "identity": "tester"},
                                response={"status": del_resp.status_code,
                                          "excerpt": (del_resp.text or "")[:300]})
            finally:
                # Always attempt owner cleanup; a 404 after a tester delete is
                # harmless and keeps the check idempotent.
                if cleanup and delete:
                    try:
                        cleanup_resp, cleanup_url, cleanup_method = _request(
                            owner_sess, delete, base, owner, variables)
                        if _ok(cleanup_resp):
                            ledger.mark_deleted(object_id)
                        else:
                            status = getattr(cleanup_resp, "status_code", None)
                            detail = (f"HTTP {status}; object {object_id} "
                                      f"remains active — manual cleanup required")
                            print(f"[CLEANUP FAILED] {cleanup_method} "
                                  f"{cleanup_url}: {detail}", flush=True)
                            finding(
                                "INFO",
                                f"Object cleanup failed — orphan remains: "
                                f"{cleanup_method} {cleanup_url}",
                                cleanup_url, detail,
                                getattr(cleanup_resp, "text", "") or "",
                                request={"method": cleanup_method,
                                         "url": cleanup_url,
                                         "identity": "owner"},
                                response={"status": status},
                                confidence="operational")
                    except Exception as exc:  # noqa: BLE001
                        print(f"[CLEANUP FAILED] {type(exc).__name__}: {exc}",
                              flush=True)
                        finding(
                            "INFO",
                            "Object cleanup failed — orphan may remain",
                            str(delete.get("path") or ""),
                            f"{type(exc).__name__}: {exc}; object "
                            f"{object_id} may remain active",
                            confidence="operational")

    return FINDINGS


if __name__ == "__main__":
    import sys
    print(run(sys.argv[1:]))
