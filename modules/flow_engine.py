#!/usr/bin/env python3
"""flow_engine.py - stateful business-logic flow testing.

Methodology:
  * Invariant-first (pashov/skills): a flow has a required sequence; violating
    the sequence must be rejected. We violate it deliberately.
  * Evidence-first (zgsfsec): capture per-step status and the final body.

Operators: skip a required step, mutate a numeric/string field at a step, or
replay the flow. A final step that succeeds when it should not is the finding.

Config (--flow flow.json):

{
  "allow_state_change": true,
  "flows": [
    {"name": "skip-payment",
     "steps": [
       {"id": "cart", "method": "POST", "path": "/cart",
        "body": {"item": "x"}, "extract": {"cart": "id"}},
       {"id": "pay", "method": "POST", "path": "/cart/{cart}/pay",
        "body": {"amount": 100}},
       {"id": "fulfill", "method": "POST", "path": "/cart/{cart}/fulfill",
        "body": {}}
     ],
     "skip": ["pay"],
     "mutations": [{"label": "negative", "step": "pay",
                    "field": "amount", "value": -5}],
     "expect": "reject_final"}
  ]
}
"""
import json
from typing import List
from urllib.parse import urljoin

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

import invariant

try:
    from modules._differential import probe_reachable, unreachable_report
except ImportError:  # direct execution from modules/
    from _differential import probe_reachable, unreachable_report

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

FINDINGS = []


def finding(severity, title, url, detail="", evidence=""):
    f = {"module": "flow_engine", "severity": severity, "title": title,
         "url": url, "detail": detail, "evidence": (evidence or "")[:500]}
    FINDINGS.append(f)
    print(f"\033[1;31m[{severity}]\033[0m {title} :: {detail}", flush=True)


def _subst(value, variables):
    if isinstance(value, dict):
        return {k: _subst(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_subst(v, variables) for v in value]
    if isinstance(value, str):
        for k, v in variables.items():
            value = value.replace("{" + k + "}", str(v))
    return value


def _extract(payload, dotted):
    cur = payload
    for part in str(dotted).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _ok(status):
    return status is not None and 200 <= status < 300


def _run_flow(base, flow, session, mutate=None, replay=False, skip=None):
    variables = {}
    skipped = set(flow.get("skip") or []) if skip is None else set(skip)
    mutate = mutate or {}
    passes = []
    text = ""
    for _pass in range(2 if replay else 1):
        last = None
        for step in flow.get("steps", []):
            sid = step.get("id", "")
            if sid in skipped:
                continue
            method = step.get("method", "POST").upper()
            path = _subst(step.get("path", "/"), variables)
            url = path if path.startswith(("http://", "https://")) else urljoin(base, path)
            body = _subst(step.get("body"), variables)
            if sid in mutate and isinstance(body, dict):
                body.update(mutate[sid])
            try:
                r = session.request(method, url, json=body, timeout=15,
                                    verify=False, allow_redirects=False)
            except Exception as e:  # noqa: BLE001
                passes.append(None)
                return passes, f"{type(e).__name__}: {e}", None
            last = r
            if not _ok(r.status_code):
                break
            if step.get("extract"):
                try:
                    payload = r.json()
                except Exception:  # noqa: BLE001
                    payload = {}
                for var, dotted in step["extract"].items():
                    val = _extract(payload, dotted)
                    if val is not None:
                        variables[var] = val

            step_assertions = step.get("invariants") or []
            if step_assertions:
                try:
                    step_body = r.json()
                except Exception:  # noqa: BLE001
                    step_body = {}
                results = invariant.evaluate(step_body, step_assertions)
                violations = invariant.violations(results)
                for v in violations:
                    finding(v.get("severity", "HIGH"),
                            f"Invariant violated: "
                            f"{flow.get('name', 'flow')} step {sid}",
                            url,
                            f"{v['path']} {v['op']} {v['expected']}; "
                            f"actual={v['actual']} ({v['reason']})",
                            (r.text or "")[:400])
                if violations:
                    mode = (step.get("on_violation")
                            or flow.get("on_violation"))
                    if mode not in ("stop", "continue"):
                        mode = ("stop" if method in
                                ("POST", "PUT", "PATCH", "DELETE")
                                else "continue")
                    if mode == "stop":
                        passes.append(last)
                        return passes, (r.text or ""), sid
        passes.append(last)
        text = last.text if last is not None else ""
    return passes, text, None


def run(targets: List[str], auth_token: str = None, flow: str = None):
    if not flow:
        print("[SKIP] flow_engine: no --flow config", flush=True)
        return []
    try:
        with open(flow) as fh:
            cfg = json.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] flow_engine: cannot read config: {e}", flush=True)
        return []
    if cfg.get("allow_state_change") is not True:
        print("[REFUSE] flow_engine: allow_state_change is not true", flush=True)
        return []

    for base in targets:
        ok, why = probe_reachable(requests.Session(), base)
        if not ok:
            unreachable_report(__name__, base, why)
            continue

        for spec in cfg.get("flows", []):
            name = spec.get("name", "flow")
            expect = spec.get("expect", "reject_final")

            variants = [("baseline", None, None)]
            if spec.get("skip"):
                variants.append(("skip", None, set(spec["skip"])))
            for m in spec.get("mutations", []):
                variants.append((m.get("label", "mutation"),
                                 {m["step"]: {m["field"]: m["value"]}}, None))

            baseline_ok = False
            baseline_payload = None
            for label, mutate, skip in variants:
                session = requests.Session()
                session.headers.update(
                    {"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
                if auth_token:
                    session.headers["Authorization"] = f"Bearer {auth_token}"

                replay = spec.get("replay", False) and label == "baseline"
                passes, text, stopped = _run_flow(
                    base, spec, session, mutate=mutate, replay=replay,
                    skip=skip)
                if not passes or passes[-1] is None:
                    print(f"[skip] flow_engine: {name}/{label}: {text}", flush=True)
                    continue
                last = passes[-1]
                try:
                    last_body = last.json()
                except Exception:  # noqa: BLE001
                    last_body = {}

                if stopped:
                    print(f"[*] flow_engine: {name}/{label}: stopped at "
                          f"step {stopped}", flush=True)
                    if label == "baseline":
                        baseline_ok = _ok(last.status_code)
                        baseline_payload = {"body": last_body}
                    continue

                assertions = spec.get("invariants") or []
                if assertions and _ok(last.status_code):
                    inv_results = invariant.evaluate(last_body, assertions,
                                                     baseline=baseline_payload)
                    for v in invariant.violations(inv_results):
                        finding(v.get("severity", "HIGH"),
                                f"Invariant violated: {name} ({label})",
                                base,
                                f"{v['path']} {v['op']} {v['expected']}; "
                                f"actual={v['actual']} ({v['reason']})",
                                text[:400])

                if label == "baseline":
                    baseline_ok = _ok(last.status_code)
                    baseline_payload = {"body": last_body}
                    if spec.get("mutations") or spec.get("skip"):
                        print(f"[*] flow_engine: {name}: baseline "
                              f"{last.status_code} "
                              f"({'control ok' if baseline_ok else 'control failed'})",
                              flush=True)
                        continue
                    if expect == "reject_final" and baseline_ok:
                        finding("CRITICAL", f"Business-logic bypass: {name} (baseline)",
                                base, f"unexpected success: {last.status_code}",
                                text[:400])
                    continue

                if replay and expect == "single_success":
                    successes = [p for p in passes if p is not None and _ok(p.status_code)]
                    if len(successes) > 1:
                        finding("CRITICAL", f"Replay accepted: {name}", base,
                                f"flow succeeded {len(successes)} times", text[:400])
                    continue

                if spec.get("mutations") or spec.get("skip"):
                    if not baseline_ok:
                        print(f"[skip] flow_engine: {name}/{label}: "
                              f"baseline did not succeed; no control", flush=True)
                        continue

                if expect == "reject_final" and _ok(last.status_code):
                    if mutate:
                        reason = "mutated field accepted"
                    elif spec.get("skip"):
                        reason = f"required step(s) skipped: {spec['skip']}"
                    else:
                        reason = "final step accepted"
                    finding("CRITICAL", f"Business-logic bypass: {name} ({label})",
                            base, f"{reason}; final step returned {last.status_code}",
                            text[:400])
                elif expect == "reject_final":
                    print(f"[*] flow_engine: {name}/{label}: correctly rejected "
                          f"({last.status_code})", flush=True)

    return FINDINGS


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(run(sys.argv[1:]))
