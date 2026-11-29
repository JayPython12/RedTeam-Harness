#!/usr/bin/env python3
"""coverage_fuzz.py - coverage-guided mutation fuzzing over HTTP.

Coverage proxy: a response signature (status + normalized-body hash + content
type). A mutant that produces a new signature is "interesting" and is added to
the corpus, then mutated further. This is AFL-style feedback without server
instrumentation; it is a proxy, not real edge coverage.

A deterministic hot-mutation set runs first (privileged fields, boundaries,
crash strings), then the corpus loop explores.

Config (--coverage coverage.json):

{
  "confirm": true,
  "allow_state_change": true,
  "endpoint": "/api/orders",
  "method": "POST",
  "seed": {"item": "x", "qty": 1},
  "iterations": 150,
  "time_budget": 30,
  "random_seed": 0
}
"""
import hashlib
import json
import random
import re
import time
from typing import List
from urllib.parse import urljoin

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []
_REPORTED = set()
PRIVILEGED = {"is_admin": True, "role": "admin", "verified": True}
NUMBERS = [-1, 0, 10 ** 9, 0.0001, "NaN", None, "1"]
STRINGS = ["", "A" * 64, "'", '"', "{{7*7}}", "crash", "../" * 3, "1", "\x00"]
ERRORS = re.compile(r"traceback|exception|stack trace|sqlstate|unhandled", re.I)


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "coverage_fuzz", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _ok(r):
    return r is not None and 200 <= r.status_code < 300


def _sig(r):
    body = re.sub(r"\d+", "N", r.text or "")
    return (r.status_code,
            hashlib.sha256(body.encode()).hexdigest()[:16],
            r.headers.get("Content-Type", "").split(";")[0])


def _send(session, method, url, body):
    try:
        return session.request(method, url, json=body, timeout=15, verify=False,
                               allow_redirects=False)
    except Exception:  # noqa: BLE001
        return None


def _contains_priv(obj, field, value):
    """Recursively look for a privileged field/value pair in a response."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == field and v == value:
                return True
            if _contains_priv(v, field, value):
                return True
    elif isinstance(obj, list):
        return any(_contains_priv(x, field, value) for x in obj)
    return False


_UNIQUE_COUNTER = [0]

def _freshen(mutant, executed):
    """Give create-style payloads a fresh numeric identity per request.

    Reusing the baseline's email/username makes every mutation fail with a
    duplicate-key error, hiding mass-assignment bugs behind a 400. The suffix
    is numeric so response signatures still normalise to the same shape.
    """
    out = dict(mutant)
    for key, val in list(out.items()):
        if key.lower() in ("email", "username", "handle", "slug") and isinstance(val, str):
            if "@" in val:
                local, _, domain = val.partition("@")
                out[key] = f"{local.split('+')[0]}+{executed}@{domain}"
            else:
                out[key] = f"{val}{executed}"
    return out


def _analyze(label, baseline, r, mutant, original, url):
    text = r.text or ""
    if r.status_code >= 500 and ERRORS.search(text):
        finding("HIGH", f"Unhandled input: 5xx with error detail ({label})", url,
                f"status {r.status_code}", text[:300])
        return
    if not _ok(baseline) and _ok(r):
        finding("HIGH", f"Accepted where baseline rejected ({label})", url,
                f"baseline {baseline.status_code} -> {r.status_code}", text[:300])
        return
    if not _ok(r):
        return
    try:
        data = r.json()
    except Exception:  # noqa: BLE001
        data = None
    for field, value in PRIVILEGED.items():
        if not (field in mutant and _contains_priv(data, field, mutant[field])):
            continue
        key = (url, field)
        if key in _REPORTED:
            return
        _REPORTED.add(key)
        finding("CRITICAL", f"Mass-assignment echo: {field} ({label})",
                url, f"injected {field}={value!r} echoed", text[:300])
        return
    for key, val in mutant.items():
        if key not in original:
            continue
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val <= 0:
            finding("HIGH", f"Negative/zero accepted: {key}={val} ({label})", url,
                    "verify impact on balances/quantities", text[:300])
            return


def _hot(seed):
    out = []
    for field, value in PRIVILEGED.items():
        out.append((f"add {field}", {**seed, field: value}))
    for key, val in seed.items():
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            out.append((f"{key}=-1", {**seed, key: -1}))
            out.append((f"{key}=NaN", {**seed, key: "NaN"}))
        elif isinstance(val, str):
            out.append((f"{key}=crash", {**seed, key: "crash"}))
    if not out:
        out.append(("empty", dict(seed)))
    return out


def _mutate(base, rng):
    mutant = dict(base)
    key = rng.choice(list(mutant.keys())) if mutant else None
    op = rng.random()
    if key is not None and op < 0.45 and isinstance(mutant[key], (int, float)) \
            and not isinstance(mutant[key], bool):
        mutant[key] = rng.choice(NUMBERS)
    elif key is not None and op < 0.75 and isinstance(mutant[key], str):
        mutant[key] = rng.choice(STRINGS)
    elif key is not None and op < 0.85:
        mutant.pop(key, None)
    else:
        field = rng.choice(list(PRIVILEGED))
        mutant[field] = PRIVILEGED[field]
    return mutant


def run(targets: List[str], auth_token: str = None, coverage: str = None):
    if not coverage:
        print("[SKIP] coverage_fuzz: no --coverage config", flush=True)
        return []
    try:
        with open(coverage) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] coverage_fuzz: cannot read config: {e}", flush=True)
        return []
    if cfg.get("confirm") is not True:
        print("[REFUSE] coverage_fuzz: confirm is not true", flush=True)
        return []

    method = cfg.get("method", "POST").upper()
    if method not in ("GET", "HEAD", "OPTIONS") and not cfg.get("allow_state_change"):
        print("[REFUSE] coverage_fuzz: mutation needs allow_state_change", flush=True)
        return []

    seed = cfg.get("seed") or {}
    iterations = min(int(cfg.get("iterations", 100)), 2000)
    budget = float(cfg.get("time_budget", 30))
    rng = random.Random(cfg.get("random_seed", 0))

    for base in targets:
        ok, why = probe_reachable(requests.Session(), base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue
        endpoint = cfg.get("endpoint", "/")
        url = endpoint if endpoint.startswith(("http://", "https://")) else urljoin(base, endpoint)
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
        if auth_token:
            session.headers["Authorization"] = f"Bearer {auth_token}"

        baseline = _send(session, method, url, seed)
        if baseline is None:
            continue
        signatures = {_sig(baseline)}
        corpus = [seed]
        started = time.monotonic()
        executed = 0

        for label, mutant in _hot(seed):
            executed += 1
            mutant = _freshen(mutant, executed)
            r = _send(session, method, url, mutant)
            if r is None:
                continue
            _analyze(label, baseline, r, mutant, seed, url)
            sig = _sig(r)
            if sig not in signatures:
                signatures.add(sig)
                corpus.append(mutant)

        for i in range(iterations):
            if time.monotonic() - started > budget:
                break
            parent = rng.choice(corpus)
            mutant = _mutate(parent, rng)
            executed += 1
            mutant = _freshen(mutant, executed)
            r = _send(session, method, url, mutant)
            if r is None:
                continue
            _analyze(f"fuzz-{i}", baseline, r, mutant, seed, url)
            sig = _sig(r)
            if sig not in signatures:
                signatures.add(sig)
                corpus.append(mutant)

        print(f"[i] coverage_fuzz: {executed} executions, "
              f"{len(signatures)} unique response signatures, "
              f"corpus {len(corpus)}", flush=True)

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
