#!/usr/bin/env python3
"""run_one keeps confirmed findings when a module times out or raises."""
import sys
import time

sys.path.insert(0, ".")
import harness


class Slow:
    FINDINGS = [{"title": "early", "severity": "CRITICAL"}]

    @staticmethod
    def run(targets, **kwargs):
        Slow.FINDINGS.append({"title": "late", "severity": "CRITICAL"})
        time.sleep(5)
        return Slow.FINDINGS


class Boom:
    FINDINGS = [{"title": "before-error", "severity": "HIGH"}]

    @staticmethod
    def run(targets, **kwargs):
        raise RuntimeError("boom")


def main():
    ok = True
    _, result, _, err = harness.run_one("slow", Slow, ["http://x"], {}, 0.2)
    titles = [f.get("title") for f in (result or [])]
    passed = err == "timeout" and "early" in titles
    ok &= passed
    print(f"[{'PASS' if passed else 'FAIL'}] timeout keeps confirmed findings")
    print(f"[{'PASS' if passed else 'FAIL'}] timeout is still reported")

    _, result, _, err = harness.run_one("boom", Boom, ["http://x"], {}, 2)
    passed = err and "RuntimeError" in err and len(result) == 1
    ok &= passed
    print(f"[{'PASS' if passed else 'FAIL'}] error keeps confirmed findings")

    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
