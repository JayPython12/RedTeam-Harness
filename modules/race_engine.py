#!/usr/bin/env python3
"""race_engine.py - concurrent TOCTOU / double-spend testing.

Methodology:
  * Invariant framing (pashov/skills x-ray): state an invariant - "at most one
    redemptions succeeds" - then try to violate it under concurrency.
  * Barrier-synchronized burst; optional last-byte-style timing is left to the
    operator's proxy (this engine aligns request start, not TCP segmentation).
  * Evidence-first (zgsfsec Full-Chain-Sentinel): capture every status/body.

The scope guard stays on for the burst; only the rate limiter is temporarily
disabled, because serializing the requests would destroy the race.

Config (--race race.json):

{
  "allow_state_change": true,
  "concurrency": 8,
  "requests": [
    {"method": "POST", "path": "/api/redeem",
     "body": {"code": "GIFT"},
     "expect_successes": 1,
     "success_http": [200, 201],
     "success_contains": "success"}
  ]
}
"""
import contextlib
import json
import socket
import ssl
import threading
from typing import List
from urllib.parse import urljoin, urlparse

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

import invariant

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

try:
    import scope as scope_mod
except Exception:  # pragma: no cover
    scope_mod = None

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []
MAX_CONCURRENCY = 50


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "race_engine", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _fire(method, url, body, headers, barrier, results):
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    session.headers.update(headers or {})
    kwargs = {"timeout": 20, "verify": False, "allow_redirects": False}
    if body is not None:
        kwargs["json"] = body
    try:
        barrier.wait(timeout=15)
    except threading.BrokenBarrierError:
        pass
    try:
        r = session.request(method, url, **kwargs)
        results.append((r.status_code, r.text))
    except Exception as e:  # noqa: BLE001
        results.append((None, f"{type(e).__name__}: {e}"))


def _target_parts(url):
    p = urlparse(url)
    return (p.hostname, p.port or (443 if p.scheme == "https" else 80),
            p.scheme == "https")


def _build_raw(method, url, body, headers):
    p = urlparse(url)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    payload = json.dumps(body).encode() if body is not None else b""
    hdrs = {"Host": p.netloc,
            "User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)",
            "Content-Type": "application/json",
            "Content-Length": str(len(payload)), "Connection": "close"}
    hdrs.update(headers or {})
    head = (f"{method} {path} HTTP/1.1\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n")
    return head.encode() + payload


def _fire_raw(target, request, barrier, results):
    host, port, use_ssl = target
    if scope_mod is not None and not scope_mod.permits_host(host):
        results.append((None, f"out of scope: {host}"))
        return
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=10)
        if use_ssl:
            sock = ssl._create_unverified_context().wrap_socket(
                sock, server_hostname=host)
        sock.sendall(request[:-1])
        try:
            barrier.wait(timeout=15)
        except threading.BrokenBarrierError:
            pass
        sock.sendall(request[-1:])
        sock.settimeout(10)
        chunks = []
        while True:
            try:
                chunk = sock.recv(65535)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks).decode("latin-1", "replace")
        status = None
        first = data.split("\r\n", 1)[0].split(" ")
        if len(first) > 1 and first[1].isdigit():
            status = int(first[1])
        body_text = data.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in data else data
        results.append((status, body_text))
    except Exception as e:  # noqa: BLE001
        results.append((None, f"{type(e).__name__}: {e}"))
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _success(status, text, spec):
    if status is None:
        return False
    if status not in set(spec.get("success_http", [200, 201, 202])):
        return False
    needle = spec.get("success_contains")
    if needle:
        return needle.lower() in (text or "").lower()
    try:
        data = json.loads(text or "")
        if isinstance(data, dict) and "code" in data:
            return str(data["code"]) in {str(c) for c in spec.get("success_codes", ["0"])}
    except Exception:  # noqa: BLE001
        pass
    return True


def _read_state(base, read, headers):
    path = read.get("path") or "/"
    url = path if path.startswith(("http://", "https://")) else urljoin(base, path)
    hdrs = dict(headers or {})
    hdrs.update(read.get("headers") or {})
    try:
        r = requests.session().request(
            str(read.get("method") or "GET").upper(), url, headers=hdrs,
            timeout=15, verify=False, allow_redirects=False)
    except Exception:  # noqa: BLE001
        return None, {}
    try:
        return url, r.json()
    except Exception:  # noqa: BLE001
        return url, {}


def run(targets: List[str], auth_token: str = None, race: str = None):
    if not race:
        print("[SKIP] race_engine: no --race config", flush=True)
        return []

    try:
        with open(race) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] race_engine: cannot read config: {e}", flush=True)
        return []

    if cfg.get("allow_state_change") is not True:
        print("[REFUSE] race_engine: allow_state_change is not true", flush=True)
        return []

    concurrency = min(int(cfg.get("concurrency", 8)), MAX_CONCURRENCY)
    for base in targets:
        ok, why = probe_reachable(requests.Session(), base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue

        for spec in cfg.get("requests", []):
            method = spec.get("method", "POST").upper()
            path = spec.get("path", "/")
            url = path if path.startswith(("http://", "https://")) else urljoin(base, path)
            headers = dict(spec.get("headers") or {})
            if auth_token:
                headers.setdefault("Authorization", f"Bearer {auth_token}")

            read_spec = spec.get("read") or cfg.get("read")
            invariants = spec.get("invariants") or cfg.get("invariants") or []
            baseline = None
            if read_spec and invariants:
                _, baseline = _read_state(base, read_spec, headers)

            sync = spec.get("sync") or cfg.get("sync") or "barrier"
            results = []
            barrier = threading.Barrier(concurrency)
            if sync == "last-byte":
                raw = _build_raw(method, url, spec.get("body"), headers)
                target = _target_parts(url)
                threads = [
                    threading.Thread(target=_fire_raw,
                                     args=(target, raw, barrier, results))
                    for _ in range(concurrency)
                ]
            else:
                threads = [
                    threading.Thread(target=_fire, args=(
                        method, url, spec.get("body"), headers, barrier, results))
                    for _ in range(concurrency)
                ]

            burst = scope_mod.burst_mode() if scope_mod else contextlib.nullcontext()
            with burst:
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()

            successes = [r for r in results if _success(r[0], r[1], spec)]
            expected = int(spec.get("expect_successes", 1))
            label = f"{method} {path}"
            if len(successes) > expected:
                finding(
                    "CRITICAL",
                    f"Race condition: {len(successes)} successes, expected {expected} ({label})",
                    url,
                    f"{concurrency} concurrent requests; invariant violated",
                    json.dumps([s[0] for s in successes]) + " | "
                    + (successes[0][1] or "")[:200],
                )
            else:
                print(f"[*] race_engine: {label}: {len(successes)} success(es) "
                      f"(expected <= {expected})", flush=True)

            if read_spec and invariants:
                read_url, after = _read_state(base, read_spec, headers)
                results_inv = invariant.evaluate(
                    after, invariants, baseline={"body": baseline})
                for v in invariant.violations(results_inv):
                    finding(v.get("severity", "HIGH"),
                            f"Race invariant violated: {label}",
                            read_url or url,
                            f"{v['path']} {v['op']} {v['expected']}; "
                            f"actual={v['actual']} ({v['reason']})",
                            json.dumps(after)[:300])

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
