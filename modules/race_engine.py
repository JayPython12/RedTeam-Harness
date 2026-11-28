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
import threading
from typing import List
from urllib.parse import urljoin

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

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

            results = []
            barrier = threading.Barrier(concurrency)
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

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
