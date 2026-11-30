#!/usr/bin/env python3
import json, os, sys, tempfile
sys.path.insert(0, ".")
import ingest as I

def main():
    lines = [
        {"template-id": "CVE-2024-1", "info": {"name": "Example RCE", "severity": "critical", "tags": ["rce"]},
         "host": "https://api.test", "matched-at": "https://api.test/v1/x", "matcher-name": "body"},
        {"type": "VULNERABILITY", "host": "https://api.test",
         "data": {"url": "https://api.test/v1/y", "description": "Weak TLS", "severity": "medium"}},
    ]
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "in.jsonl")
        with open(p, "w") as fh:
            for line in lines: fh.write(json.dumps(line) + "\n")
        out = I.load(p)
        ok = (len(out) == 2
              and any(f["severity"] == "CRITICAL" and "Example RCE" in f["title"] for f in out)
              and any(f["severity"] == "MEDIUM" and "Weak TLS" in f["title"] for f in out)
              and all(f["confidence"] == "candidate" for f in out))
        print(f"[{'PASS' if ok else 'FAIL'}] nuclei + bbot ingest: {len(out)} findings")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
