# Lab validation

Local-only checks used to validate detectors end-to-end. These are intentionally
vulnerable labs, not bounty targets.

## 2026-12-08

| Module | Lab | Result | Notes |
|---|---|---|---|
| `injection` (SQLi) | OWASP Juice Shop | **CRITICAL confirmed** | `/rest/products/search?q=`; 53/72 SQL payloads triggered SQLite errors |
| `dom_xss` | OWASP Juice Shop | **HIGH browser-confirmed** | `/#/search?q=`; Angular sink executed the payload |
| `ssrf` | OWASP Juice Shop | no finding | `/redirect?url=` is not a backend fetch; differential preflight suppressed it |
| `cmd_injection` | DVWA 1.10, `/vulnerabilities/exec/`, security low | **CRITICAL confirmed** | `;echo <marker>`; session Cookie + form `Submit` required |
| `injection` (XXE) | WebGoat, `/WebGoat/xxe/simple` and `/xxe/content-type` | parser accepted, no harness finding | `lessonCompleted:true`; no file content in response, so no impact evidence |

## Command-injection shell matrix

`verify_command_injection_shell_matrix.py` runs the payloads through the
resolved `sh`, `bash`, `zsh`, and `dash` binaries.

Important correction: the original DVWA "miss table" was **not** a shell-support
result. Dash supports backticks, `$()`, `${IFS}`, and newlines. The original
backtick/`$()` payloads were malformed (`;`echo marker`` executes the marker as
a command), and `%0a` was inert because requests encoded it again. The payloads
were fixed, and the matrix now asserts real shell behavior plus return codes.

- semicolon, pipe, IFS, quote-split, backtick, `$()`, and newline work across the
  tested shells
- brace expansion was only asserted for bash; zsh did not execute the tested
  brace form in this environment
- `derived_payloads()` output is never present in the request

## Open validation items

- Blind XXE via external DTD and `--oob-auto` against a parser that resolves
  external DTDs. WebGoat `/WebGoat/xxe/blind` is the intended target.
- A content-returning XXE endpoint for in-band/error-based detector proof.
- DVWA medium-security timing/blind command injection (`|sleep 5`,
  `&sleep 5`) to exercise the timing fallback.
- Generic `evidence.positive_markers` + `requires_content_regex` config for
  app-specific success signals. It must be marker **and** content evidence, not
  marker alone.

## Machine-readable outcomes

`examples/labs/xxe-outcomes.json` records the WebGoat XXE gap as
`needs_follow_up` so `coverage.py` can show it in the gap report.
