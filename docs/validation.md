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
| `injection` (XXE, in-band) | Broken Crystals, `/api/metadata` | `sha256:3bc197f0...` | `07d14ca` | **CRITICAL confirmed** | external entity returned `/etc/passwd` in the response |
| `injection` (SSTI body) | Broken Crystals, `/api/render` | `sha256:3bc197f0...` | `07d14ca` | **CRITICAL confirmed** | `{{=7331*7}}` -> `51317`; doT JS execution -> `uid=1000(node)` |
| `cmd_injection` (direct) | Broken Crystals, `/api/spawn` | `sha256:3bc197f0...` | `07d14ca` | **CRITICAL confirmed** | `command=id` -> `uid=1000(node)`; `command=cat /etc/passwd` |
| `injection` (LFI) | Broken Crystals, `/api/file` | `sha256:3bc197f0...` | `07d14ca` | **CRITICAL confirmed** | `path=/etc/passwd` returned `/etc/passwd` |
| `injection` (open redirect) | Broken Crystals, `/api/goto` | `sha256:3bc197f0...` | `07d14ca` | **HIGH confirmed** | `url=https://evil.example` -> `Location: https://evil.example` |
| `authz` (BOLA/BFLA) | Broken Crystals, `admin`/`user` | `sha256:3bc197f0...` | `25759b7` | **CRITICAL confirmed** | tester read admin `userinfo`, `fullinfo`, `adminpermission`, and `id/1`; anon `fullinfo` |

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

## Command-injection detector contracts

The shell mode uses the three-part contract: gate off must make no requests,
reflected-only output is not a finding, and derived output (the product of a
command, not a string in the payload) is the CRITICAL proof.

`direct: true` is for endpoints that pass the parameter to `exec`/`spawn`
without a shell (for example Broken Crystals `/api/spawn?command=`). Shell
metacharacters do not apply there; the module instead requires:

- **baseline** — a benign argument that the endpoint accepts and answers
  predictably (for example `echo harness-baseline`). If this hangs or errors,
  the endpoint cannot be tested safely.
- **control** — a second benign value used to establish the normal response
  and timing, so an ordinary page cannot satisfy the marker check.
- **direct payloads** — `id`, `cat /etc/passwd`, and `uname -a`, each with a
  strong output regex. The expected output must be absent from the payload,
  the baseline, and the control. A bare command echo is not proof.

### HTTP 500 handling

A 500 response by itself is **inconclusive**, never a finding. `requests`
treats 4xx/5xx responses as falsy, so the detector now distinguishes
`resp is None` (request failed) from a real error response and inspects the
body. It reports only when the marker, derived value, or direct-command
pattern appears in that body and is absent from the baseline/control. A 500
without the expected output is skipped, not upgraded.

## Negative controls

These prove the detector is not firing on ordinary page content.

| Module | Lab | Request | Expected |
|---|---|---|---|
| `injection` (LFI) | Broken Crystals | `/api/file?path=readme.txt` | no finding |
| `injection` (SSTI) | Broken Crystals | `POST /api/render` body `hello` | no finding |
| `injection` (LFI) | local fixture | page containing `www-data:`, `HTTP_HOST`, `/bin/sh` | no finding |
| `ssrf` | OWASP Juice Shop | `/redirect?url=` | no finding; differential suppressed it |

Broken Crystals is an intentionally vulnerable benchmark. Its confirmed rows
verify detector coverage, not newly discovered vulnerabilities.

### Multi-identity authz (Broken Crystals)

| Endpoint | Identity | Observed | Differential | Severity |
|---|---|---|---|---|
| `GET /api/v2/userinfo/admin` | owner admin | 200 admin JSON | control | — |
| `GET /api/v2/userinfo/admin` | tester user | 200 admin JSON | BOLA | CRITICAL |
| `GET /api/v2/userinfo/admin` | anonymous | 403 | control | — |
| `GET /api/v2/userinfo/user` | tester user | 200 own JSON | control (token honored) | — |
| `GET /api/users/fullinfo/admin` | tester user | 200 full record | BOLA | CRITICAL |
| `GET /api/users/fullinfo/admin` | anonymous | 200 full record | unauth exposure | CRITICAL |
| `GET /api/users/one/admin/adminpermission` | tester user | 200 `isAdmin:true` | BOLA | CRITICAL |
| `GET /api/users/id/1` | tester user | 200 admin record | BOLA | CRITICAL |
| `GET /api/users/id/1` | anonymous | 200 admin record | unauth exposure | CRITICAL |

### Ground-truth bench

`examples/labs/expected/brokencrystals-expected.json` cites the benchmark’s
published vulnerability list and includes documented gaps. `bench.py` scores
`harness-findings.json` (actual detector output, not PoC output):

```
expected=25 required=11 required_hit=11 gaps_open=14 extras=0
total_recall=44%
```

The gate is: all required findings detected and zero extras. The 14 open gaps
are listed with references so they are visible, not hidden.

### Screenshot masking

PoC screenshot generators call `mask_page()` before every capture. Masked
values include Google/AWS-style keys, `postgres://` URLs, password/token
assignments, phone numbers, and authorization headers. New screenshot steps
must use the same helper and should capture curated pages, not arbitrary live
URLs.

## Open validation items

- Generic `evidence.positive_markers` + `requires_content_regex` config for
  app-specific success signals. It must be marker **and** content evidence, not
  marker alone.

## Machine-readable outcomes

`examples/labs/xxe-outcomes.json` records the WebGoat XXE gap as
`needs_follow_up` so `coverage.py` can show it in the gap report.
