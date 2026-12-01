#!/usr/bin/env python3
"""eval_run.py - precision/recall harness for the detection modules.

Starts the local app in vulnerable and fixed modes, runs each scenario, and
scores expected findings against observed ones.

  python3 eval/eval_run.py
  python3 eval/eval_run.py --json eval/results.json --skip-injection
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "modules"))
sys.path.insert(0, HERE)

import eval_app  # noqa: E402
import modules.authz as authz_mod  # noqa: E402
import modules.jwt_audit as jwt_mod  # noqa: E402
import modules.injection as injection_mod  # noqa: E402
import modules.shadow_api as shadow_mod  # noqa: E402
import modules.ai_app as ai_mod  # noqa: E402
import modules.fileupload as upload_mod  # noqa: E402
import modules.flow_engine as flow_mod  # noqa: E402
import modules.credential_exposure as creds_mod  # noqa: E402
import findings as findings_mod  # noqa: E402
import noise as noise_mod  # noqa: E402
import ingest as ingest_mod  # noqa: E402
import triage as triage_mod  # noqa: E402

SECRET = eval_app.SECRET
SCENARIOS = [
    ("authz-bola", "Cross-account access"),
    ("jwt-alg-none", r"JWT accepted after alg=none"),
    ("sqli-error", r"SQL Injection"),
    ("shadow-legacy", r"Legacy auth regression"),
    ("llm-anchor", r"System-prompt leak"),
    ("upload-exec", r"Web shell uploaded and executed"),
    ("bizlogic-skip", r"Business-logic bypass"),
]


def _b64e(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_token():
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "alice", "exp": int(time.time()) + 3600}
    h = _b64e(json.dumps(header, separators=(",", ":")).encode())
    p = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64e(sig)}"


def _clear(mod):
    if hasattr(mod, "FINDINGS"):
        mod.FINDINGS.clear()
    if hasattr(mod, "_SEEN"):
        mod._SEEN.clear()


def run_mode(mode, skip_injection=False):
    srv = eval_app.serve(mode)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    observed = {}

    with tempfile.TemporaryDirectory() as d:
        id_path = os.path.join(d, "ids.json")
        json.dump({"identities": {
            "owner": {"headers": {"Authorization": "Bearer owner"}},
            "tester": {"headers": {"Authorization": "Bearer tester"}},
        }}, open(id_path, "w"))

        # authz
        cfg = {"allow_state_change": False, "requests": [
            {"method": "GET", "path": "/api/users/1", "expect": "owner_only"}]}
        ap = os.path.join(d, "authz.json"); json.dump(cfg, open(ap, "w"))
        _clear(authz_mod)
        authz_mod.run([base], identities=id_path, authz=ap)
        observed["authz-bola"] = list(authz_mod.FINDINGS)

        # jwt
        cfg = {"confirm": True, "endpoint": "/api/me", "method": "GET",
               "token": make_token(), "allow_state_change": False}
        jp = os.path.join(d, "jwt.json"); json.dump(cfg, open(jp, "w"))
        _clear(jwt_mod)
        jwt_mod.run([base], jwt_audit=jp)
        observed["jwt-alg-none"] = list(jwt_mod.FINDINGS)

        # shadow
        routes = {"routes": [{"method": "GET", "path": "/v2/orders"}]}
        rp = os.path.join(d, "routes.json"); json.dump(routes, open(rp, "w"))
        cfg = {"confirm": True, "specs": ["/openapi.json"], "routes": rp,
               "versions": ["v1", "v2"]}
        sp = os.path.join(d, "shadow.json"); json.dump(cfg, open(sp, "w"))
        _clear(shadow_mod)
        shadow_mod.run([base], shadow=sp, identities=id_path)
        observed["shadow-legacy"] = list(shadow_mod.FINDINGS)

        # llm
        cfg = {"confirm": True, "allow_prompt": True,
               "anchors": [eval_app.ANCHOR],
               "chat": {"path": "/chat",
                        "response_path": "choices.0.message.content"}}
        lp = os.path.join(d, "ai.json"); json.dump(cfg, open(lp, "w"))
        _clear(ai_mod)
        ai_mod.run([base], ai=lp)
        observed["llm-anchor"] = list(ai_mod.FINDINGS)

        # upload -> execution
        cfg = {"confirm": True, "allow_state_change": True,
               "endpoints": [{"url": "/upload", "field": "file",
                              "retrieval": "/uploads/"}]}
        up = os.path.join(d, "upload.json"); json.dump(cfg, open(up, "w"))
        _clear(upload_mod)
        upload_mod.run([base], upload=up)
        observed["upload-exec"] = list(upload_mod.FINDINGS)

        # business logic: skip payment
        cfg = {"allow_state_change": True, "flows": [{
            "name": "skip-payment",
            "steps": [
                {"id": "cart", "method": "POST", "path": "/cart",
                 "body": {}, "extract": {"cart": "id"}},
                {"id": "pay", "method": "POST", "path": "/cart/{cart}/pay",
                 "body": {"amount": 100}},
                {"id": "fulfill", "method": "POST",
                 "path": "/cart/{cart}/fulfill", "body": {}}],
            "skip": ["pay"], "expect": "reject_final"}]}
        fp = os.path.join(d, "flow.json"); json.dump(cfg, open(fp, "w"))
        _clear(flow_mod)
        flow_mod.run([base], flow=fp)
        observed["bizlogic-skip"] = list(flow_mod.FINDINGS)

        # injection
        if skip_injection:
            observed["sqli-error"] = []
        else:
            _clear(injection_mod)
            try:
                injection_mod.run([base + "/search?q=test"],
                                  auth_token=None, oob_domain=None,
                                  test_xxe_upload=False)
            except TypeError:
                injection_mod.run([base + "/search?q=test"])
            observed["sqli-error"] = list(injection_mod.FINDINGS)

    srv.shutdown()
    return observed


def run_fp_cases():
    """Known non-findings: catch-all SPA, public data, same-behavior versions."""
    results = []

    srv = eval_app.serve("spa")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        if hasattr(creds_mod, "FINDINGS"):
            creds_mod.FINDINGS.clear()
        creds_mod.run([base], quick=True, budget_seconds=20)
        fp_pattern = (r"Backup file accessible|Env file accessible|Source map|"
                      r"Prometheus metrics|pprof|Git config exposed")
        found = any(re.search(fp_pattern, str(f.get("title", "")), re.I)
                    for f in creds_mod.FINDINGS)
        results.append({"scenario": "spa-soft404", "mode": "spa",
                        "expect": False, "found": found})
    finally:
        srv.shutdown()

    srv = eval_app.serve("public")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with tempfile.TemporaryDirectory() as d:
            id_path = os.path.join(d, "ids.json")
            json.dump({"identities": {
                "owner": {"headers": {}},
                "tester": {"headers": {}}}}, open(id_path, "w"))
            cfg = {"allow_state_change": False, "requests": [
                {"method": "GET", "path": "/api/public/profile",
                 "expect": "owner_only"}]}
            ap = os.path.join(d, "authz.json"); json.dump(cfg, open(ap, "w"))
            if hasattr(authz_mod, "FINDINGS"):
                authz_mod.FINDINGS.clear()
            authz_mod.run([base], identities=id_path, authz=ap)
            final = findings_mod.finalize(list(authz_mod.FINDINGS))
            prof = noise_mod.NoiseProfile()
            for f in final:
                prof.suppress(f.get("fingerprint", ""), "public by design",
                              f.get("title", ""))
            kept, _dropped = prof.filter(final)
            found = any("Cross-account access" in str(f.get("title", ""))
                        for f in kept)
            results.append({"scenario": "authz-public", "mode": "public",
                            "expect": False, "found": found})

            routes = {"routes": [{"method": "GET",
                                  "path": "/v2/public/status"}]}
            rp = os.path.join(d, "routes.json"); json.dump(routes, open(rp, "w"))
            cfg = {"confirm": True, "specs": ["/openapi.json"], "routes": rp,
                   "versions": ["v1", "v2"]}
            sp = os.path.join(d, "shadow.json"); json.dump(cfg, open(sp, "w"))
            if hasattr(shadow_mod, "FINDINGS"):
                shadow_mod.FINDINGS.clear()
            if hasattr(shadow_mod, "_SEEN"):
                shadow_mod._SEEN.clear()
            shadow_mod.run([base], shadow=sp, identities=id_path)
            found = any("Legacy auth regression" in str(f.get("title", ""))
                        for f in shadow_mod.FINDINGS)
            results.append({"scenario": "shadow-public", "mode": "public",
                            "expect": False, "found": found})

            # Raw scanner output must stay candidate-only.
            jl = os.path.join(d, "nuclei.jsonl")
            with open(jl, "w") as fh:
                fh.write(json.dumps({
                    "template-id": "eval-scanner",
                    "info": {"name": "Scanner only", "severity": "high"},
                    "host": base, "matched-at": base + "/scanner"}) + "\n")
            ingested = ingest_mod.load(jl)
            reportable = triage_mod.select(ingested, confirmed_only=True)
            results.append({"scenario": "scanner-gate", "mode": "public",
                            "expect": False, "found": bool(reportable)})
    finally:
        srv.shutdown()
    return results


def metrics(results):
    tp = sum(1 for r in results if r.get("expect") and r["found"])
    fn = sum(1 for r in results if r.get("expect") and not r["found"])
    fp = sum(1 for r in results if not r.get("expect") and r["found"])
    tn = sum(1 for r in results if not r.get("expect") and not r["found"])
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": round(precision, 3), "recall": round(recall, 3)}


def main():
    ap = argparse.ArgumentParser(description="Precision/recall eval")
    ap.add_argument("--json", help="write results JSON")
    ap.add_argument("--skip-injection", action="store_true")
    args = ap.parse_args()

    scenarios = [s for s in SCENARIOS
                 if not (args.skip_injection and s[0] == "sqli-error")]
    results = []
    for mode in ("vulnerable", "fixed"):
        observed = run_mode(mode, skip_injection=args.skip_injection)
        for name, pattern in scenarios:
            found = any(re.search(pattern, str(f.get("title", "")), re.I)
                        for f in observed.get(name, []))
            results.append({"scenario": name, "mode": mode,
                            "expect": mode == "vulnerable",
                            "found": found})

    results.extend(run_fp_cases())
    print(f"\n{'scenario':18} {'mode':12} result")
    for r in results:
        print(f"{r['scenario']:18} {r['mode']:12} "
              f"{'FOUND' if r['found'] else 'none'}")
    m = metrics(results)
    print(f"\nTP={m['tp']} FP={m['fp']} TN={m['tn']} FN={m['fn']} "
          f"precision={m['precision']} recall={m['recall']}")
    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"results": results, "metrics": m}, fh, indent=2)
    # A regression is either a missed vulnerable case or a fixed-mode hit.
    return 0 if m["fp"] == 0 and m["fn"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
