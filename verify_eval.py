#!/usr/bin/env python3
import json, subprocess, sys, tempfile, os
def main():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "results.json")
        p = subprocess.run([sys.executable, "eval/eval_run.py", "--json", out],
                           capture_output=True, text=True, timeout=380)
        data = json.load(open(out)) if os.path.exists(out) else {}
        m = data.get("metrics") or {}
        ok = (p.returncode == 0 and m.get("precision") == 1.0
              and m.get("recall") == 1.0 and m.get("fp") == 0
              and m.get("fn") == 0)
        print(f"[{'PASS' if ok else 'FAIL'}] eval metrics: {m}")
        if not ok:
            print((p.stdout or "")[-1200:])
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1
if __name__ == "__main__":
    sys.exit(main())
