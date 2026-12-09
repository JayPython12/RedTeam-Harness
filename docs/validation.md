# Lab validation

Local-only checks used to validate detectors end-to-end. These are intentionally
vulnerable labs, not bounty targets.

## 2026-12-08

| Module | Lab | Image digest | Harness commit | Result | Evidence |
|---|---|---|---|---|---|
| `injection` (SQLi, error) | OWASP Juice Shop | `sha256:adaf6a6c...` | `b5cc5b7` | signal | 53/72 payloads produced SQLite errors |
| `sqli_extract` (SQLi, UNION) | OWASP Juice Shop | `sha256:adaf6a6c...` | `b5cc5b7` | **CRITICAL confirmed** | `'))` + 10 columns -> `sqlite_version() = 3.44.2` |
| `dom_xss` | OWASP Juice Shop | `sha256:adaf6a6c...` | `b5cc5b7` | **HIGH browser-confirmed** | `/#/search?q=`; Angular sink executed the payload |
| `ssrf` | OWASP Juice Shop | `sha256:adaf6a6c...` | `b5cc5b7` | no finding | `/redirect?url=` is not a backend fetch; differential preflight suppressed it |
| `cmd_injection` | DVWA 1.10, `/vulnerabilities/exec/`, security low | `sha256:dae203fe...` | `b5cc5b7` | **CRITICAL confirmed** | `;echo <marker>`; session Cookie + form `Submit` required |
| `cmd_injection` (timing) | DVWA 1.10, `/vulnerabilities/exec/`, security medium | `sha256:dae203fe...` | `582734e` | **HIGH confirmed** | `;sleep 5` delayed 10.7s over a 3.1s baseline; timing fallback |
| `injection` (XXE) | WebGoat, `/WebGoat/xxe/simple` and `/xxe/content-type` | `sha256:95c23e70...` | `b5cc5b7` | parser accepted, no harness finding | `lessonCompleted:true`; no file content in response, so no impact evidence |
| `injection` (blind XXE) | WebGoat, `/WebGoat/xxe/blind` | `sha256:95c23e70...` | `8c37c0c` | **CRITICAL confirmed** | `--oob-local` external DTD fetched by `Java/25.0.4.1`; callback `GET /xxe-dtd-…` |
| `injection` (XXE, in-band) | Broken Crystals, `/api/metadata` | `sha256:3bc197f0...` | working tree | **CRITICAL confirmed** | external entity returned `/etc/passwd` in the response |
| `injection` (SSTI body) | Broken Crystals, `/api/render` | `sha256:3bc197f0...` | working tree | **CRITICAL confirmed** | `{{=7*7}}` -> `49`; doT JS execution -> `uid=1000(node)` |
| `cmd_injection` (direct) | Broken Crystals, `/api/spawn` | `sha256:3bc197f0...` | working tree | **CRITICAL confirmed** | `command=id` -> `uid=1000(node)`; `command=cat /etc/passwd` |
| `injection` (LFI) | Broken Crystals, `/api/file` | `sha256:3bc197f0...` | working tree | **CRITICAL confirmed** | `path=/etc/passwd` returned `/etc/passwd` |
| `injection` (open redirect) | Broken Crystals, `/api/goto` | `sha256:3bc197f0...` | working tree | **HIGH confirmed** | `url=https://evil.example` -> `Location: https://evil.example` |

## Command-injection shell matrix

`verify_command_injection_shell_matrix.py` runs the payloads through the
resolved `sh`, `bash`, `zsh`, and `dash` binaries.

Important correction: the original DVWA "miss table" was **not** a shell-support
result. Dash supports backticks, `$()`, `${IFS}`, and newlines. The original
backtick/`$()` payloads were malformed: they executed the marker as a command
instead of echoing it. `%0a` was inert because requests encoded it again. The payloads
were fixed, and the matrix now asserts real shell behavior plus return codes.

- semicolon, pipe, IFS, quote-split, backtick, `$()`, and newline work across the
  tested shells
- brace expansion is shell-position-specific: it works in word position
  (`echo {echo,x}`) on bash and zsh, but not in command position in the tested
  zsh form (`true; {echo,x}`)
- `derived_payloads()` output is never present in the request

## Open validation items

- Generic `evidence.positive_markers` + `requires_content_regex` config for
  app-specific success signals. It must be marker **and** content evidence, not
  marker alone.

## Machine-readable outcomes

`examples/labs/xxe-outcomes.json` records the WebGoat XXE gap as
`needs_follow_up` so `coverage.py` can show it in the gap report.
