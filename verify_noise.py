#!/usr/bin/env python3
import os, sys, tempfile
sys.path.insert(0, ".")
import noise as N

def main():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "noise.json")
        prof = N.NoiseProfile(p)
        prof.suppress("abc123", "SPA catch-all", "Backup file exposed")
        prof.save()
        back = N.NoiseProfile(p)
        kept, dropped = back.filter([
            {"fingerprint": "abc123", "title": "Backup file exposed"},
            {"fingerprint": "def456", "title": "Real BOLA"}])
        ok = (len(kept) == 1 and kept[0]["fingerprint"] == "def456"
              and len(dropped) == 1 and back.is_suppressed({"fingerprint": "abc123"}))
        print(f"[{'PASS' if ok else 'FAIL'}] suppress/filter/save-load")
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
