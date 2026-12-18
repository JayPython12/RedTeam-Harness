#!/usr/bin/env python3
"""redact.py - evidence redaction for reports and PoC artifacts.

Masks credentials and tokens while leaving IDs, timestamps and response shapes
that help a triager. Adapted from the evidence-hygiene discipline in
Claude-BugHunter (MIT).
"""
import re

PATTERNS = [
    (re.compile(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._~+/=-]+"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)(https?://[^\s/\x22']+/(?:v2|v3)/)[A-Za-z0-9_-]{16,}"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)(https?://[^\s/\x22']+\.tenderly\.co/)"
                r"[A-Za-z0-9_-]{16,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(https?://[^\s/\x22']+\.quiknode\.pro/)"
                r"[A-Za-z0-9_-]{16,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(https?://rpc\.ankr\.com/[a-z0-9-]+/)"
                r"[A-Za-z0-9_-]{16,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization:\s*basic\s+)[A-Za-z0-9+/=]+"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:set-)?cookie:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),
     "[JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[GITHUB_TOKEN]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[SLACK_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), "[PRIVATE_KEY]"),
]

SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key",
                     "proxy-authorization"}

_URL_SECRET = re.compile(
    r"(?i)([?&](?:token|secret|password|passwd|api[_-]?key|key|code|otp|"
    r"session|auth)=)[^&#\s]+")
_BODY_SECRET = re.compile(
    r"(?i)([\"']?(?:token|secret|password|passwd|api[_-]?key|authorization)"
    r"[\"']?\s*[:=]\s*)([\"']?)([^\"',}\s&]+)")


def redact_url(url):
    if not url:
        return url
    return redact_text(_URL_SECRET.sub(r"\1[REDACTED]", str(url)))


def redact_body(text):
    if not text:
        return text
    return _BODY_SECRET.sub(r"\1\2[REDACTED]", redact_text(text))


def redact_text(text):
    if not text:
        return text
    out = str(text)
    for pattern, repl in PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_headers(headers):
    if not headers:
        return headers
    return {k: ("[REDACTED]" if str(k).lower() in SENSITIVE_HEADERS else v)
            for k, v in headers.items()}


def redact_finding(finding):
    out = dict(finding)
    out["evidence"] = redact_text(out.get("evidence"))
    out["detail"] = redact_text(out.get("detail"))
    request = dict(out.get("request") or {})
    if request.get("headers"):
        request["headers"] = redact_headers(request["headers"])
    if request.get("body"):
        request["body"] = redact_text(str(request["body"]))
    out["request"] = request
    response = dict(out.get("response") or {})
    response["excerpt"] = redact_text(response.get("excerpt"))
    out["response"] = response
    out["redacted"] = True
    return out


def redact_all(findings):
    return [redact_finding(f) for f in findings]


if __name__ == "__main__":
    import sys
    print(redact_text(sys.stdin.read()))
