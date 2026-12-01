#!/usr/bin/env python3
"""End-to-end CLI dispatch for the newer modules: authz, shadow_api, ai."""
import json, os, subprocess, sys, tempfile, threading
from http.server import ThreadingHTTPServer
sys.path.insert(0, "."); sys.path.insert(0, "eval")
import eval_app

def main():
    srv = eval_app.serve("vulnerable")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with tempfile.TemporaryDirectory() as d:
            ids = os.path.join(d, "ids.json")
            json.dump({"identities": {
                "owner": {"headers": {"Authorization": "Bearer owner"}},
                "tester": {"headers": {"Authorization": "Bearer tester"}}}},
                open(ids, "w"))
            authz = os.path.join(d, "authz.json")
            json.dump({"allow_state_change": False, "requests": [
                {"method": "GET", "path": "/api/users/1",
                 "expect": "owner_only"}]}, open(authz, "w"))
            routes = os.path.join(d, "routes.json")
            json.dump({"routes": [{"method": "GET", "path": "/v2/orders"}]},
                      open(routes, "w"))
            shadow = os.path.join(d, "shadow.json")
            json.dump({"confirm": True, "specs": ["/openapi.json"],
                       "routes": routes, "versions": ["v1", "v2"]},
                      open(shadow, "w"))
            ai = os.path.join(d, "ai.json")
            json.dump({"confirm": True, "allow_prompt": True,
                       "anchors": [eval_app.ANCHOR],
                       "chat": {"path": "/chat",
                                "response_path": "choices.0.message.content"}},
                      open(ai, "w"))
            scope = os.path.join(d, "scope.yaml")
            open(scope, "w").write('engagement: e2e\nin_scope: ["127.0.0.1"]\n')
            out = os.path.join(d, "out")
            p = subprocess.run(
                [sys.executable, "harness.py", "-t", base,
                 "--scope", scope, "--identities", ids,
                 "--authz", authz, "--shadow", shadow, "--ai", ai,
                 "--modules", "authz,shadow_api,ai",
                 "--max-rps", "20", "--module-timeout", "60",
                 "-o", out],
                capture_output=True, text=True, timeout=240, cwd=".")
            reports = os.path.join(out, "reports")
            js = [f for f in os.listdir(reports) if f.startswith("findings_")] \
                if os.path.isdir(reports) else []
            md = [f for f in os.listdir(reports) if f.startswith("report_")] \
                if os.path.isdir(reports) else []
            modules = set()
            if js:
                data = json.load(open(os.path.join(reports, js[0])))
                modules = {f.get("module") for f in data}
            coverage = os.path.join(out, "coverage.json")
            ok = (p.returncode == 0 and len(js) == 1 and len(md) == 1
                  and {"authz", "shadow_api", "ai_app"} <= modules
                  and os.path.exists(coverage))
            print(f"[{'PASS' if ok else 'FAIL'}] CLI dispatch: "
                  f"rc={p.returncode} modules={sorted(modules)}")
            if not ok:
                print((p.stdout or "")[-1200:])
                print((p.stderr or "")[-600:])
    finally:
        srv.shutdown()
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
