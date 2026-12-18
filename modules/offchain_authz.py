#!/usr/bin/env python3
"""offchain_authz.py - off-chain auth and binding checks.

Distilled from authorized Web3 frontend/API reviews where the contracts were
fine but the application layer trusted client-controlled data:

  1. signed_binding  - server accepts a client-supplied digest (for example a
                       Safe ``txDataHash`` field) as the thing the signature
                       covers, while storing a different payload, or accepts
                       the same signed request twice.
  2. control_endpoints - state-changing control/fork/threshold APIs reachable
                       without authentication. A capability URL is not auth.
  3. rpc_exposure    - public JS bundles embed live RPC provider URLs/keys.
                       Optional read-only validation checks whether the key
                       works anonymously or with a spoofed Origin header.
                       Only ``eth_chainId`` is ever sent; no admin or
                       state-changing provider methods.
  4. surface_parity  - REST lookups keyed only by an object query parameter
                       (for example ``?user_address=``) and WebSocket channels
                       that omit the REST Bearer requirement.

Config (--offchain offchain.json). Every state-changing section requires
``confirm: true`` and ``allow_state_change: true`` (top-level or per section):

{
  "confirm": true,
  "allow_state_change": true,
  "signed_binding": {
    "endpoint": "/api/signed-action",
    "method": "POST",
    "baseline_body": {"payload": {"to": "0x..."}, "digest": "0x...",
                      "signature": "0x..."},
    "digest_field": "digest",
    "payload_field": "payload",
    "payload_mutations": [{"to": "0x0000000000000000000000000000000000000000"}],
    "replay": true,
    "success": {"status": [200, 201], "regex": "ok"},
    "verify_path": "/api/actions"
  },
  "control_endpoints": [
    {"method": "POST", "path": "/api/control", "body": {"value": 0},
     "success_status": [200, 201], "verify_path": "/api/control/state",
     "verify_regex": "\"value\"\\s*:\\s*0"}
  ],
  "rpc_exposure": {
    "scan": true, "validate": true,
    "spoof_origin": "https://app.example",
    "max_bundles": 20, "timeout": 10
  },
  "surface_parity": {
    "owner_headers": {"Authorization": "Bearer ..."},
    "rest": [{"path": "/v1/records", "param": "user_address",
              "value": "0x..."}],
    "ws": ["wss://api.example/v1/records/ws"],
    "rest_requires_auth": true
  }
}

Secrets in findings are masked; provider keys never appear in output. Only use
this against authorized targets and keep validation traffic minimal.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

try:
    import identity as identity_mod
except ImportError:  # pragma: no cover - direct module execution
    identity_mod = None

try:
    from modules import websocket_attacks as _ws
except ImportError:  # direct execution from modules/
    try:
        import websocket_attacks as _ws
    except ImportError:  # pragma: no cover
        _ws = None

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS: List[dict] = []
_SEEN: set = set()

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# Only read-only JSON-RPC method used for validation.
_RPC_READ_METHOD = "eth_chainId"

_RPC_PATTERNS = [
    ("Alchemy", re.compile(
        r"(?P<url>https://[a-z0-9.-]+\.g\.alchemy\.com/v2/"
        r"(?P<key>[A-Za-z0-9_-]{16,}))")),
    ("Alchemy", re.compile(
        r"(?P<url>https://[a-z0-9.-]+\.alchemyapi\.io/v2/"
        r"(?P<key>[A-Za-z0-9_-]{16,}))")),
    ("Infura", re.compile(
        r"(?P<url>https://[a-z0-9.-]+\.infura\.io/v3/"
        r"(?P<key>[A-Za-z0-9]{16,}))")),
    ("Tenderly", re.compile(
        r"(?P<url>https://[a-z0-9.-]+\.tenderly\.co/"
        r"(?P<key>[A-Za-z0-9_-]{16,}))")),
    ("QuickNode", re.compile(
        r"(?P<url>https://[a-z0-9-]+\.quiknode\.pro/"
        r"(?P<key>[A-Za-z0-9_-]{16,}))")),
    ("Ankr", re.compile(
        r"(?P<url>https://rpc\.ankr\.com/[a-z0-9-]+/"
        r"(?P<key>[A-Za-z0-9_-]{16,}))")),
]

_JS_REF_RE = re.compile(
    r"""(?:src|href)\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']""", re.I)
_JS_STRING_RE = re.compile(r"""["']([^"'\s]+\.js(?:\?[^"'\s]*)?)["']""")

# Module-level aliases so behavioural tests can patch the transport.
raw_ws_handshake = getattr(_ws, "raw_ws_handshake", None)
recv_ws_frame = getattr(_ws, "recv_ws_frame", None)


def finding(severity: str, title: str, url: str, detail: str = "",
            evidence: str = "", confidence: str = "confirmed"):
    key = (title, url)
    if key in _SEEN:
        return None
    _SEEN.add(key)
    f = {
        "module": "offchain",
        "severity": severity,
        "title": title,
        "url": url,
        "detail": detail,
        "evidence": (evidence or "")[:400],
        "confidence": confidence,
    }
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)
    return f


def _gate(cfg: dict, sec: dict) -> bool:
    confirm = sec.get("confirm", cfg.get("confirm"))
    allow = sec.get("allow_state_change", cfg.get("allow_state_change"))
    return confirm is True and allow is True


def _session(headers: Optional[dict] = None) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    for k, v in (headers or {}).items():
        s.headers[k] = str(v)
    return s


def _resolve_secrets(value):
    if identity_mod is not None:
        try:
            return identity_mod.resolve(value)
        except Exception:  # noqa: BLE001
            pass
    if isinstance(value, dict):
        if set(value.keys()) == {"env"}:
            return os.environ.get(value["env"], "")
        return {k: _resolve_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_secrets(v) for v in value]
    return value


def _url(base: str, path: str) -> str:
    path = str(path or "/")
    return path if path.startswith(("http://", "https://", "ws://", "wss://")) \
        else urljoin(base, path)


def _accepted(resp, statuses, regex=None) -> bool:
    if resp is None:
        return False
    if isinstance(statuses, (int, str)):
        statuses = [statuses]
    wanted = {int(s) for s in (statuses or [200, 201, 202])}
    if resp.status_code not in wanted:
        return False
    if regex and not re.search(str(regex), resp.text or "", re.I):
        return False
    return True


def _set_path(obj: Any, dotted: str, value: Any) -> Any:
    """Set ``dotted`` inside obj (dict/list) in place and return obj."""
    parts = [p for p in str(dotted).split(".") if p]
    if not parts:
        return obj
    cur = obj
    for part in parts[:-1]:
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return obj
        elif isinstance(cur, dict):
            if part not in cur:
                return obj
            cur = cur[part]
        else:
            return obj
    last = parts[-1]
    if isinstance(cur, dict):
        cur[last] = value
    elif isinstance(cur, list):
        try:
            cur[int(last)] = value
        except (ValueError, IndexError):
            pass
    return obj


def _get_path(obj: Any, dotted: str, default=None):
    cur = obj
    for part in str(dotted).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return default
        else:
            return default
    return cur


# ---------------------------------------------------------------------------
# 1. Signed payload / client-supplied digest binding
# ---------------------------------------------------------------------------

def test_signed_binding(base: str, cfg: dict, sec: dict,
                        auth_token: Optional[str] = None):
    if not sec:
        return
    if not _gate(cfg, sec):
        print("[REFUSE] offchain signed_binding: confirm and "
              "allow_state_change must be true", flush=True)
        return
    endpoint = _url(base, sec.get("endpoint", "/"))
    method = str(sec.get("method") or "POST").upper()
    baseline = sec.get("baseline_body")
    if not isinstance(baseline, (dict, list)):
        print("[SKIP] offchain signed_binding: baseline_body missing", flush=True)
        return
    headers = dict(_resolve_secrets(sec.get("headers") or {}))
    headers.setdefault("Content-Type", "application/json")
    if auth_token:
        headers.setdefault("Authorization", f"Bearer {auth_token}")
    session = _session(headers)
    success = sec.get("success") or {}
    statuses = success.get("status") or [200, 201, 202]
    regex = success.get("regex")

    def send(body):
        try:
            return session.request(method, endpoint, json=body, timeout=20,
                                   verify=False, allow_redirects=False)
        except requests.exceptions.RequestException as e:
            print(f"[SKIP] offchain signed_binding: request failed: {e}",
                  flush=True)
            return None

    baseline_resp = send(copy.deepcopy(baseline))
    if not _accepted(baseline_resp, statuses, regex):
        print(f"[skip] offchain signed_binding: baseline not accepted "
              f"({getattr(baseline_resp, 'status_code', None)})", flush=True)
        return

    # Replay the exact signed body.
    if sec.get("replay", True):
        replay_resp = send(copy.deepcopy(baseline))
        if _accepted(replay_resp, statuses, regex):
            finding("HIGH", "Signed request replay accepted", endpoint,
                    "the same signed request body was accepted twice; verify "
                    "nonce/digest consumption before effects",
                    (replay_resp.text or "")[:250], "confirmed")

    payload_field = sec.get("payload_field")
    digest_field = sec.get("digest_field")
    mutations = sec.get("payload_mutations") or []
    if not (payload_field and digest_field and mutations):
        return
    for mut in mutations:
        body = copy.deepcopy(baseline)
        payload = _get_path(body, payload_field)
        if payload is None:
            print(f"[skip] offchain signed_binding: payload_field "
                  f"{payload_field!r} not found", flush=True)
            continue
        if isinstance(mut, dict) and "path" in mut and "value" in mut:
            _set_path(payload, mut["path"], mut["value"])
            mutated_desc = f"{mut['path']}={mut['value']!r}"
        elif isinstance(mut, dict) and isinstance(payload, dict):
            payload.update(copy.deepcopy(mut))
            mutated_desc = ", ".join(f"{k}={v!r}" for k, v in mut.items())
        else:
            payload = mut
            mutated_desc = repr(mut)
        _set_path(body, payload_field, payload)
        # Digest and signature remain exactly as in baseline. If the server
        # recomputed the digest from the payload this request must fail.
        resp = send(body)
        if not _accepted(resp, statuses, regex):
            continue
        verify_path = sec.get("verify_path")
        verify_regex = sec.get("verify_regex")
        confidence = "candidate"
        extra = ""
        if verify_path:
            try:
                vr = session.get(_url(base, verify_path), timeout=15,
                                 verify=False, allow_redirects=False)
                text = vr.text or ""
                needle = str(mut.get("value") if isinstance(mut, dict)
                             and "value" in mut else
                             (list(mut.values())[0] if isinstance(mut, dict)
                              and mut else mut))
                if (verify_regex and re.search(str(verify_regex), text, re.I)) \
                        or (not verify_regex and needle in text):
                    confidence = "confirmed"
                    extra = "; mutated payload persisted in read-back"
            except requests.exceptions.RequestException:
                pass
        finding("HIGH",
                "Client-supplied digest accepted for mutated signed payload",
                endpoint,
                f"kept {digest_field} and signature unchanged while changing "
                f"{payload_field} ({mutated_desc}); endpoint accepted the "
                f"request{extra}. The server must recompute the EIP-712 hash "
                "from the payload and bind signer/nonce/chain/contract.",
                (resp.text or "")[:250], confidence)


# ---------------------------------------------------------------------------
# 2. Unauthenticated control endpoints
# ---------------------------------------------------------------------------

def test_control_endpoints(base: str, cfg: dict):
    raw = cfg.get("control_endpoints")
    if not raw:
        return
    if isinstance(raw, dict):
        sec = raw
        specs = sec.get("endpoints") or []
    else:
        sec = cfg
        specs = raw
    if not isinstance(specs, list):
        print("[SKIP] offchain control_endpoints: expected list", flush=True)
        return
    for spec in specs:
        if not isinstance(spec, dict):
            continue
        method = str(spec.get("method") or "POST").upper()
        path = spec.get("path") or "/"
        endpoint = _url(base, path)
        if method not in SAFE_METHODS and not _gate(cfg, spec):
            print(f"[REFUSE] offchain control_endpoints: {method} {path} "
                  "needs confirm + allow_state_change", flush=True)
            continue
        headers = dict(_resolve_secrets(spec.get("headers") or {}))
        anon = _session(headers)
        statuses = spec.get("success_status") or [200, 201, 202]
        regex = spec.get("success_regex")
        params = _resolve_secrets(spec.get("params") or {})
        try:
            resp = anon.request(
                method, endpoint,
                json=(_resolve_secrets(spec["body"])
                      if spec.get("body") is not None else None),
                params=params or None, timeout=20, verify=False,
                allow_redirects=False)
        except requests.exceptions.RequestException as e:
            print(f"[SKIP] offchain control_endpoints: {method} {path}: {e}",
                  flush=True)
            continue
        if not _accepted(resp, statuses, regex):
            continue
        confidence = "candidate"
        extra = "validate downstream state change and scope with the owner"
        verify_path = spec.get("verify_path")
        if verify_path:
            try:
                vr = anon.request(
                    str(spec.get("verify_method") or "GET").upper(),
                    _url(base, verify_path),
                    headers=_resolve_secrets(spec.get("verify_headers") or {}),
                    timeout=15, verify=False, allow_redirects=False)
                vtext = vr.text or ""
                vregex = spec.get("verify_regex")
                if (vregex and re.search(str(vregex), vtext, re.I)) or \
                        (not vregex and 200 <= vr.status_code < 300 and vtext):
                    confidence = "confirmed"
                    extra = "state effect observed via anonymous read-back"
            except requests.exceptions.RequestException:
                pass
        finding(str(spec.get("severity") or "HIGH"),
                f"Unauthenticated control endpoint accepted: {method} {path}",
                endpoint,
                f"anonymous request matched success criteria "
                f"(HTTP {resp.status_code}); capability URL is not "
                f"authentication; {extra}",
                (resp.text or "")[:250], confidence)


# ---------------------------------------------------------------------------
# 3. Public JS RPC provider key exposure + read-only access validation
# ---------------------------------------------------------------------------

def _mask_key(key: str) -> str:
    digest = hashlib.sha256(key.encode()).hexdigest()[:10]
    return f"{key[:4]}...{digest}"


def _masked_url(url: str, key: str) -> str:
    return url.replace(key, _mask_key(key))


def _find_rpc_keys(text: str) -> List[dict]:
    out = []
    for provider, pat in _RPC_PATTERNS:
        for m in pat.finditer(text or ""):
            url = m.group("url")
            key = m.group("key")
            out.append({"provider": provider, "url": url, "key": key,
                        "host": urlparse(url).netloc})
    return out


def _harvest_bundles(base: str, session: requests.Session,
                     max_bundles: int = 20, timeout: int = 10) -> str:
    texts = []
    queue = [base]
    seen = set()
    try:
        r = session.get(base, timeout=timeout, verify=False,
                        allow_redirects=True)
        texts.append(r.text or "")
        html = r.text or ""
    except requests.exceptions.RequestException:
        return ""
    for ref in _JS_REF_RE.findall(html):
        full = urljoin(base, ref)
        if full not in seen:
            seen.add(full)
            queue.append(full)
    fetched = 0
    # Also harvest lazy chunks referenced as plain JS strings in fetched code.
    idx = 0
    while idx < len(queue) and fetched < max_bundles:
        url = queue[idx]
        idx += 1
        if url.rstrip("/") == base.rstrip("/"):
            continue
        if not url.startswith(("http://", "https://")):
            continue
        try:
            rr = session.get(url, timeout=timeout, verify=False,
                             allow_redirects=True)
        except requests.exceptions.RequestException:
            continue
        if rr.status_code != 200:
            continue
        body = rr.text or ""
        if len(body) > 2 * 1024 * 1024:
            body = body[:2 * 1024 * 1024]
        texts.append(body)
        fetched += 1
        if fetched < max_bundles:
            for ref in _JS_STRING_RE.findall(body):
                if not (ref.endswith(".js") or ".js?" in ref):
                    continue
                full = urljoin(url, ref)
                if full not in seen and full.startswith(("http://", "https://")):
                    seen.add(full)
                    queue.append(full)
    return "\n".join(texts)


def _probe_rpc_json(url: str, headers: Optional[dict] = None,
                    timeout: int = 10):
    """Read-only eth_chainId probe. Never calls admin/state-changing methods."""
    session = _session()
    payload = {"jsonrpc": "2.0", "id": 1, "method": _RPC_READ_METHOD,
               "params": []}
    try:
        r = session.post(url, json=payload, headers=headers or {},
                         timeout=timeout, verify=False, allow_redirects=False)
    except requests.exceptions.RequestException as e:
        return False, f"request failed: {type(e).__name__}"
    try:
        data = r.json()
    except ValueError:
        return False, f"HTTP {r.status_code}: non-JSON response"
    if isinstance(data, dict) and data.get("result"):
        return True, str(data["result"])
    err = data.get("error") if isinstance(data, dict) else None
    if isinstance(err, dict):
        return False, f"HTTP {r.status_code}: RPC error {err.get('code')}"
    return False, f"HTTP {r.status_code}: no result"


def test_rpc_exposure(base: str, session: requests.Session, cfg: dict,
                      sec: dict):
    if not sec:
        sec = {"scan": True, "validate": False}
    if sec.get("scan", True) is False:
        return
    max_bundles = int(sec.get("max_bundles") or 20)
    timeout = int(sec.get("timeout") or 10)
    text = _harvest_bundles(base, session, max_bundles=max_bundles,
                            timeout=timeout)
    if not text:
        return
    found = _find_rpc_keys(text)
    if not found:
        return
    validate = sec.get("validate") is True
    spoof_origin = sec.get("spoof_origin") or (
        f"https://{urlparse(base).netloc}")
    report_unvalidated = sec.get("report_unvalidated", True)
    seen = set()
    for item in found:
        key = item["key"]
        fp = (item["provider"], item["host"],
              hashlib.sha256(key.encode()).hexdigest())
        if fp in seen:
            continue
        seen.add(fp)
        masked = _masked_url(item["url"], key)
        validated = False
        if validate:
            ok, info = _probe_rpc_json(item["url"], {}, timeout)
            if ok:
                validated = True
                finding("HIGH",
                        f"Leaked RPC provider key accepted anonymously: "
                        f"{item['provider']}",
                        base,
                        f"key {masked} on {item['host']} returned "
                        f"eth_chainId={info} without auth or Origin; "
                        f"quota/fee abuse risk (read-only eth_chainId probe, "
                        f"no admin access attempted)",
                        f"key={_mask_key(key)}; eth_chainId={info}",
                        "confirmed")
            elif spoof_origin:
                ok2, info2 = _probe_rpc_json(
                    item["url"], {"Origin": spoof_origin}, timeout)
                if ok2:
                    validated = True
                    finding("HIGH",
                            f"Leaked RPC provider key accepts spoofed Origin: "
                            f"{item['provider']}",
                            base,
                            f"key {masked} on {item['host']} rejected "
                            f"anonymous use but returned eth_chainId={info2} "
                            f"with client-supplied Origin {spoof_origin}; "
                            f"allowlist bypass/quota exposure (read-only "
                            f"probe, no admin access attempted)",
                            f"key={_mask_key(key)}; eth_chainId={info2}",
                            "confirmed")
                else:
                    print(f"[*] offchain rpc_exposure: {item['provider']} key "
                          f"at {item['host']} rejected anonymous/spoofed "
                          f"validation ({info})", flush=True)
        if not validated and report_unvalidated:
            detail = (f"provider key embedded in public JS bundle on "
                      f"{item['host']} ({_mask_key(key)}); exposure is real "
                      f"but access not confirmed")
            if validate:
                detail += "; anonymous and spoofed-Origin read-only probes " \
                          "were rejected or unavailable"
            finding("MEDIUM",
                    f"RPC provider key exposed in public JS: "
                    f"{item['provider']}",
                    base, f"{detail}; url={masked}", masked, "candidate")


# ---------------------------------------------------------------------------
# 4. REST object query-param BOLA and REST/WS auth parity
# ---------------------------------------------------------------------------

def _meaningful_json(payload: Any) -> bool:
    ignore = {"status", "success", "ok", "message", "error", "code"}
    if isinstance(payload, list):
        return len(payload) > 0
    if isinstance(payload, dict):
        for k, v in payload.items():
            if k.lower() in ignore:
                continue
            if isinstance(v, (list, dict, str)) and len(v) > 0:
                return True
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return True
    return False


def _json_shape(payload: Any) -> str:
    if isinstance(payload, dict):
        return f"object keys={sorted(payload.keys())[:12]}"
    if isinstance(payload, list):
        return f"list count={len(payload)}"
    return type(payload).__name__


def _rest_parity(base: str, sec: dict, auth_token: Optional[str]):
    owner_headers = dict(_resolve_secrets(sec.get("owner_headers") or {}))
    if auth_token:
        owner_headers.setdefault("Authorization", f"Bearer {auth_token}")
    owner_session = _session(owner_headers) if owner_headers else None
    anon = _session(_resolve_secrets(sec.get("anon_headers") or {}))
    for spec in sec.get("rest") or []:
        if isinstance(spec, str):
            spec = {"path": spec}
        path = spec.get("path") or "/"
        endpoint = _url(base, path)
        params = dict(_resolve_secrets(spec.get("params") or {}))
        if spec.get("param"):
            params[str(spec["param"])] = _resolve_secrets(spec.get("value", ""))
        method = str(spec.get("method") or "GET").upper()
        try:
            a_resp = anon.request(method, endpoint, params=params or None,
                                  timeout=15, verify=False,
                                  allow_redirects=False)
        except requests.exceptions.RequestException:
            continue
        if not (200 <= a_resp.status_code < 300):
            continue
        try:
            a_payload = a_resp.json()
        except ValueError:
            continue
        if not _meaningful_json(a_payload):
            continue
        owner_payload = None
        owner_match = False
        if owner_session is not None:
            try:
                o_resp = owner_session.request(method, endpoint,
                                               params=params or None,
                                               timeout=15, verify=False,
                                               allow_redirects=False)
                if 200 <= o_resp.status_code < 300:
                    owner_payload = o_resp.json()
                    owner_match = owner_payload == a_payload
            except (requests.exceptions.RequestException, ValueError):
                pass
        shown = f"{endpoint}?{urlencode(params)}" if params else endpoint
        shape = _json_shape(a_payload)
        if owner_match:
            finding("CRITICAL",
                    "Unauthenticated object query-parameter read (BOLA)",
                    shown,
                    f"anonymous {method} returned the same non-empty JSON as "
                    f"the owner baseline ({shape}); object selector is a query "
                    f"parameter, not authorization",
                    f"HTTP {a_resp.status_code}; {shape}", "confirmed")
        else:
            finding("HIGH",
                    "Object query-parameter returns data without auth "
                    "(verify ownership)",
                    shown,
                    f"anonymous {method} returned non-empty JSON ({shape}) "
                    f"using only a caller-supplied object parameter; confirm "
                    f"against an owner baseline",
                    f"HTTP {a_resp.status_code}; {shape}", "candidate")


def _ws_url(base: str, raw: str) -> str:
    if raw.startswith(("ws://", "wss://")):
        return raw
    joined = urljoin(base, raw)
    parsed = urlparse(joined)
    scheme = "wss" if parsed.scheme == "https" else "ws"
    return urlunparse(parsed._replace(scheme=scheme))


def _ws_parity(base: str, sec: dict):
    specs = sec.get("ws") or []
    if isinstance(specs, str):
        specs = [specs]
    for raw in specs:
        if isinstance(raw, dict):
            url = _ws_url(base, raw.get("url") or raw.get("path") or "/")
            headers = dict(_resolve_secrets(raw.get("headers") or {}))
            expect_auth = raw.get("expect_auth", True)
            label = raw.get("name") or url
        else:
            url = _ws_url(base, str(raw))
            headers = {}
            expect_auth = True
            label = url
        if raw_ws_handshake is None:
            print("[SKIP] offchain surface_parity: WS helper unavailable",
                  flush=True)
            return
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            continue
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        use_ssl = parsed.scheme == "wss"
        try:
            sock, resp = raw_ws_handshake(
                host, port, path, headers=headers or None,
                use_ssl=use_ssl, timeout=10)
        except Exception:  # noqa: BLE001
            continue
        if not sock:
            continue
        frame = None
        if recv_ws_frame is not None and sec.get("read_frame", True):
            try:
                frame = recv_ws_frame(sock, timeout=2)
            except Exception:  # noqa: BLE001
                frame = None
        try:
            sock.close()
        except Exception:  # noqa: BLE001
            pass
        confidence = "confirmed" if expect_auth else "candidate"
        suffix = " (JSON data frame received before any auth message)" \
            if frame else " (verify first-message auth requirement)"
        parity = (" REST counterpart requires Bearer auth,"
                  if sec.get("rest_requires_auth") else "")
        finding("HIGH", "Unauthenticated WebSocket channel accepted", label,
                f"WS handshake returned HTTP 101 without Bearer/cookie.{parity}"
                f"{suffix}",
                "HTTP 101 without credentials" +
                (f"; frame={str(frame)[:120]}" if frame else ""),
                confidence)


def test_surface_parity(base: str, cfg: dict, sec: dict,
                        auth_token: Optional[str]):
    if not sec:
        return
    if sec.get("rest"):
        _rest_parity(base, sec, auth_token)
    if sec.get("ws"):
        _ws_parity(base, sec)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run(targets: List[str], offchain: str = None,
        auth_token: str = None):
    cfg: dict = {}
    if offchain:
        try:
            with open(offchain, encoding="utf-8") as fh:
                cfg = json.load(fh) or {}
        except Exception as e:  # noqa: BLE001
            print(f"[ERROR] offchain: cannot read config: {e}", flush=True)
            return []
    elif os.environ.get("OFFCHAIN_CONFIG"):
        try:
            with open(os.environ["OFFCHAIN_CONFIG"], encoding="utf-8") as fh:
                cfg = json.load(fh) or {}
        except Exception as e:  # noqa: BLE001
            print(f"[ERROR] offchain: cannot read env config: {e}", flush=True)
            return []

    session = _session()
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"

    for base in targets:
        ok, why = probe_reachable(session, base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue

        # Passive scan is safe without a config. Active sections are opt-in.
        if cfg.get("signed_binding"):
            test_signed_binding(base, cfg, cfg["signed_binding"], auth_token)
        if cfg.get("control_endpoints"):
            test_control_endpoints(base, cfg)
        if cfg.get("rpc_exposure", True) is not False and \
                ("rpc_exposure" in cfg or not cfg):
            test_rpc_exposure(base, session, cfg,
                              cfg.get("rpc_exposure") or {})
        if cfg.get("surface_parity"):
            test_surface_parity(base, cfg, cfg["surface_parity"],
                                auth_token)

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run([sys.argv[1]] if len(sys.argv) > 1
              else ["http://localhost:8080"]))
