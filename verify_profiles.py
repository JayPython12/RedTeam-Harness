#!/usr/bin/env python3
import sys
sys.path.insert(0, ".")
import profiles as P

def main():
    a = P.select("stable", ["authz", "defi", "shadow_api"])
    b = P.select("all", ["authz", "defi", "shadow_api"])
    ok = a == ["authz", "shadow_api"] and b == ["authz", "defi", "shadow_api"]
    print(f"[{'PASS' if ok else 'FAIL'}] profile selection: {a} / {b}")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
