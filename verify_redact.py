#!/usr/bin/env python3
import sys
sys.path.insert(0, ".")
import redact as R

def main():
    text = ("Authorization: Bearer abc.def.ghi\nCookie: session=secret\n"
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef\n"
            "AKIAABCDEFGHIJKLMNOP\n"
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")
    out = R.redact_text(text)
    ok = ("abc.def.ghi" not in out and "session=secret" not in out
          and "eyJhbGci" not in out and "AKIAABCDEFGHIJKLMNOP" not in out
          and "PRIVATE KEY-----\nAAAA" not in out
          and "[REDACTED]" in out and "[JWT]" in out)
    print(f"[{'PASS' if ok else 'FAIL'}] token/cookie/key redaction")

    f = R.redact_finding({"evidence": "Authorization: Bearer zzz",
                          "detail": "cookie: a=b",
                          "request": {"headers": {"Authorization": "Bearer zzz"}},
                          "response": {"excerpt": "AKIAABCDEFGHIJKLMNOP"}})
    ok2 = (f["request"]["headers"]["Authorization"] == "[REDACTED]"
           and "zzz" not in f["evidence"] and "a=b" not in f["detail"]
           and "AKIA" not in f["response"]["excerpt"] and f["redacted"])
    print(f"[{'PASS' if ok2 else 'FAIL'}] finding redaction")

    url = R.redact_url("https://x/api?q=1&token=abc123&api_key=xyz789")
    body = R.redact_body('{"password":"hunter2","token":"abc123"}')
    ok3 = ("abc123" not in url and "xyz789" not in url
           and "hunter2" not in body and "abc123" not in body
           and "[REDACTED]" in url and "[REDACTED]" in body)
    print(f"[{'PASS' if ok3 else 'FAIL'}] URL/body redaction")

    all_ok = ok and ok2 and ok3
    print("\nRESULT:", "ALL PASS" if all_ok else "FAILURES")
    return 0 if all_ok else 1

if __name__ == "__main__":
    sys.exit(main())
