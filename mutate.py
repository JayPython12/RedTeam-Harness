#!/usr/bin/env python3
"""mutate.py - deterministic payload mutations for WAF-aware retries.

Each mutation is a (label, value). The engine still needs an application
oracle; a 200 response is not proof.
"""
import re
from urllib.parse import quote


def _toggle_case(payload):
    return "".join(c.upper() if i % 2 else c.lower()
                   for i, c in enumerate(payload))


def _sql_comment(payload):
    return re.sub(r"\s+", "/**/", payload)


def _sql_tab(payload):
    return re.sub(r"\s+", "%09", payload)


def _sql_newline(payload):
    return re.sub(r"\s+", "%0a", payload)


def _sql_plus(payload):
    return re.sub(r"\s+", "+", payload)


XSS_VARIANTS = [
    ("script upper", lambda p: p.replace("<script", "<SCRIPT").replace("</script", "</SCRIPT")),
    ("script mixed", lambda p: p.replace("<script", "<ScRiPt").replace("</script", "</ScRiPt")),
    ("svg alt", lambda p: p.replace("<script>", "<svg onload=").replace("</script>", ">")),
    ("attr quote", lambda p: p.replace('"', "'")),
]


def variants(payload, kind="auto"):
    if not payload:
        return []
    kind = (kind or "auto").lower()
    out = [("raw", payload)]
    if kind in ("auto", "sql", "generic"):
        out += [
            ("url-encoded", quote(payload, safe="")),
            ("double-url-encoded", quote(quote(payload, safe=""), safe="")),
            ("case-toggle", _toggle_case(payload)),
            ("sql-comments", _sql_comment(payload)),
            ("sql-tab", _sql_tab(payload)),
            ("sql-newline", _sql_newline(payload)),
            ("sql-plus", _sql_plus(payload)),
            ("mixed-case-comments", _sql_comment(_toggle_case(payload))),
        ]
        if "'" in payload:
            out += [
                ("double-quote", payload.replace("'", '"')),
                ("html-entity-quote", payload.replace("'", "&#39;")),
                ("unicode-quote", payload.replace("'", "\uff07")),
            ]
    if kind in ("auto", "xss", "generic") and "<" in payload:
        for label, fn in XSS_VARIANTS:
            out.append((label, fn(payload)))
        out.append(("html-entities", payload.replace("<", "&lt;").replace(">", "&gt;")))
    seen, final = set(), []
    for label, value in out:
        if value in seen or value == payload and label != "raw":
            continue
        seen.add(value)
        final.append((label, value))
    return final
