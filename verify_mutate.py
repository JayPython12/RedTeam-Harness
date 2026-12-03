#!/usr/bin/env python3
"""Behavioural test for mutate.py encoding variants."""
import sys

sys.path.insert(0, ".")
import mutate


def main():
    payload = "<svg onload=alert(1)>"
    values = dict(mutate.variants(payload, "xss"))
    wanted = ["url-encoded", "double-url-encoded", "html-entities",
              "numeric-entities", "hex-entities", "overlong-utf8",
              "percent-u"]
    missing = [w for w in wanted if w not in values]
    ok1 = not missing
    print(f"[{'PASS' if ok1 else 'FAIL'}] XSS variants present "
          f"{'missing: ' + ','.join(missing) if missing else ''}")

    all_values = list(values.values())
    ok2 = len(all_values) == len(set(all_values))
    print(f"[{'PASS' if ok2 else 'FAIL'}] variants are unique")

    sql = dict(mutate.variants("1' OR 1=1--", "sql"))
    ok3 = "sql-comments" in sql and "double-url-encoded" in sql
    print(f"[{'PASS' if ok3 else 'FAIL'}] SQL variants keep comment/encoding")

    ok4 = mutate.variants("", "xss") == []
    print(f"[{'PASS' if ok4 else 'FAIL'}] empty payload -> no variants")

    ok = all([ok1, ok2, ok3, ok4])
    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
