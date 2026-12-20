# Red Team Harness

A modular web / API / DeFi red-team harness with engagement scope enforcement,
a global rate limit, and a behavioural test suite for every module.

**Authorized testing only.** Run it against systems you own or have written
permission to test. The `--scope` file is not a formality; it is enforced.
Scoped mode is the default. For an authorized engagement that deliberately has
no host allowlist (pentest, vulnerability discovery, internal lab), opt out
explicitly with `--unscoped` or `mode: open` in the scope file.

## Install

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
# Optional: browser, TLS, HTTP/2, WebSocket, wallet helpers
pip install -r requirements-optional.txt
python3 -m playwright install chrome   # only for browser-backed modules
```

Python 3.11+.

## Quick start

```bash
cp scope.example.yaml scope.yaml     # edit: in_scope, exclude, window, contacts

python3 harness.py \
  -t https://target.example \
  --scope scope.yaml \
  --max-rps 10 \
  --modules cors,framework,protocol,defi,creds \
  --creds-quick \
  -o ./output
```

Reports land in `output/reports/` as `findings_*.json` and `report_*.md`; the
Markdown header records the engagement, scope mode, in-scope, exclude and
window. Every finding carries a stable ID, fingerprint, confidence and
replayable request.
`output/coverage.json` records which paths were tested; compare it with
`discovery/routes.json` to see uncovered routes:

```bash
python3 coverage.py --coverage output/coverage.json --routes discovery/routes.json
```

## Open / unscoped assessments

The harness works across bug bounty, client/internal pentest, SOW/ROE, and
open-ended vulnerability discovery. When an authorized engagement does not
enforce a host allowlist, select open mode explicitly. Omitting both `--scope`
and `--unscoped` is refused so scope enforcement cannot be disabled by accident.

```bash
# CLI opt-out: no in_scope host allowlist, private/lab ranges allowed
python3 harness.py -t https://target.internal --unscoped \
  --max-rps 5 --modules recon,cors,authz -o output/

# Equivalent scope file (still lockable, still supports exclude/window/headers)
cat > open-scope.yaml <<'YAML'
engagement: acme-open-pentest
mode: open              # or: unscoped: true
exclude:
  - "*.blocked.internal"
max_rps: 5
window: "2026-12-01T00:00:00Z/2026-12-31T23:59:59Z"
assessment:
  type: client
  authorization: "SOW-2026-014"
YAML
python3 harness.py -t https://target.internal --scope open-scope.yaml \
  --require-lock --modules all -o output/
```

In open mode every host (including private/loopback/link-local ranges) is
permitted unless it matches an `exclude` rule. The request/DNS/socket/browser
guards remain installed, and exclusions, the engagement window, rate limits,
stop file, mission budget, audit chain, headers, and risk gates still apply.
Scoped mode remains the default; open mode cannot be combined with `in_scope`.

Open missions can omit `scope:` entirely by setting `mode: open` (or
`unscoped: true`). A mission that selects open mode and a scoped scope file is
rejected instead of silently weakening the file. Helper CLIs (`discover_http.py`,
`auth_browser.py`, `retest.py`, `provision.py`, `har_ingest.py`) accept the same
`--unscoped`/`--no-scope` flag, or a scope file containing `mode: open`.

## Bounty workflow (phase 1)

```bash
# 1. discover endpoints + generate authz seeds
python3 discover_http.py -t https://api.example -o discovery/
# optional: boot the SPA in headless Chrome and capture runtime XHR/fetch
python3 discover_http.py -t https://app.example -o discovery/ \
  --scope scope.yaml --runtime --runtime-pages "/dashboard,/settings"

# 2. log in as owner/tester and emit identities.json (passwords from env)
python3 auth_bootstrap.py -c auth.json -o identities.json

# 3. run the critical-class modules
python3 harness.py -t https://api.example --scope scope.yaml \
  --identities identities.json \
  --endpoints discovery/endpoints.txt \
  --modules authz,graphql_authz,flow_engine,race_engine,cors,creds \
  --max-rps 10 -o output/

# 4. replay confirmed findings, then dedupe + candidate reports
python3 retest.py output/reports/findings_*.json --scope scope.yaml \
  --identities identities.json -o retest/
python3 triage.py retest/findings_confirmed.json -o triage/ --program acme \
  --confirmed-only --require-retest --verify-report --case case/
```

`auth_bootstrap.py` reads passwords from env (`{"env": "OWNER_PASS"}`), writes
`identities.json` at mode 0600, and never writes the password. For SPA or
OTP-gated logins, drive a real browser instead:

```bash
python3 auth_browser.py -c auth-browser.json -o identities.json --scope scope.yaml
```

### Evidence ledger and report gate

A finding is not reportable until it has observation + reproduction + impact
evidence. The case ledger is an append-only JSONL file with SHA-256 artifacts;
`triage.py --verify-report` refuses to emit reports if the gate fails.

```bash
python3 case_ledger.py init case/
python3 case_ledger.py hypothesis case/ --text "IDOR on /orders/{id}" \
  --revisit "needs a second account"
python3 case_ledger.py evidence case/ --hypothesis H-... \
  --role observation --file raw/owner-vs-tester.txt
python3 case_ledger.py evidence case/ --hypothesis H-... \
  --role reproduction --file raw/replay.sh
python3 case_ledger.py evidence case/ --hypothesis H-... \
  --role impact --file raw/impact.txt
python3 case_ledger.py verdict case/ --hypothesis H-... \
  --status confirmed --finding F-... --rationale "replayed from a clean session"
python3 case_ledger.py verify case/ --report
python3 case_ledger.py render case/      # case/evidence-validation.md
python3 case_ledger.py context case/     # short blackboard summary

python3 triage.py output/reports/findings_*.json -o triage/ \
  --confirmed-only --verify-report --case case/
```

A confirmed hypothesis with a missing role fails the gate; `provisional`
verdicts also block the report. Evidence files are copied to `case/artifacts/`
and their hashes are re-checked on every `verify`.

### Scope lock (entry gate)

The scope file can be locked to its SHA-256 before an engagement. With
`--require-lock`, the harness refuses to start if the file changed.

```bash
python3 scope.py --scope scope.yaml --lock
python3 scope.py --scope scope.yaml --verify-lock

python3 harness.py -t https://app.example --scope scope.yaml \
  --require-lock --modules authz,cors -o output/

# after operator confirmation only:
python3 scope.py --scope scope.yaml --amend --reason "add test host" --confirm
```

Amendments are appended to `scope.yaml.amendments.jsonl`, then the lock is
refreshed.

### Mission, risk gates, and audit (P0)

`scope.yaml` is the host boundary. `mission.yaml` adds the behaviour boundary:
explicit risk approvals, an optional module allowlist, a stop file, a request
and time budget, and the authorization reference.

```bash
cp mission.example.yaml mission.yaml          # edit authorization + scope
python3 mission.py --mission mission.yaml --validate --summary

python3 harness.py -t https://app.example --mission mission.yaml \
  --audit output/audit.jsonl --modules cors,graphql_authz -o output
```

Risk classes are exact: `read`, `oob`, `credential`, `state_change`,
`financial`, `destructive`, `exfil`. A mission that allows `read` does **not**
implicitly allow `state_change`. Modules that are read-only until configured
(`fileupload`, `authz`, `race_engine`, `csrf`, `xss`, ...) are escalated to
`state_change` when their JSON config is supplied.

```bash
python3 risk.py --module fileupload --mission mission.yaml --json
```

`--allow-risk state_change` adds a CLI approval, which is written to the audit
log. The mission's `stop_file` is checked before every DNS lookup, socket
connect, HTTP request, browser request, and between modules. `budget` limits
total network actions and wall-clock time.

The audit log is append-only and hash-chained. Parameters are hashed, secrets
are redacted, and each event links to the previous one:

```bash
python3 audit.py --path output/audit.jsonl --verify --summary
```

The scope guard now covers `requests`, `socket.getaddrinfo`,
`socket.connect`/`connect_ex`, browser route helpers, and a
`guarded_subprocess_run` helper. Private, loopback, link-local, and reserved
addresses are denied unless the host is an explicit IP literal in `in_scope`
or the scope sets `allow_private: true` (local labs only). This closes the
raw-socket and DNS-rebinding gap; out-of-scope actions are blocked and appear
as `scope_denied` events in the audit log.

### Target/auth manifest (generic)

`targets.yaml` is program-agnostic: URLs, environments, auth modes, and named
roles. Auth modes are `none`, `bearer`, `basic`, `cookie`, `header`, and
`api_key`; secrets come from `*_env` variables by default. Named roles can
override auth/headers/cookies and generate an `identities.json` for authz.

```bash
python3 targets.py --manifest targets.yaml --validate --summary
python3 targets.py --manifest targets.yaml --identities output/identities.json

python3 harness.py --target-manifest targets.yaml \
  --mission mission.yaml --modules cors,authz -o output
```

v1 uses one shared HTTP session per run. Configured auth/headers are applied by
an origin-bound request guard: only the exact scheme/host/port receives them,
explicit caller headers win case-insensitively, and they are stripped before a
cross-origin redirect is sent. Transport headers (`Host`, `Content-Length`,
`Connection`, `Transfer-Encoding`, `Proxy-Authorization`, ...) are rejected at
validation time. A single target's bearer/basic token is also exposed to modules
as `--jwt`; with multiple targets no global token is set. Named-role
`identities.json` still uses the first target. There is no program-name or
vendor-specific logic.

### Corpus normalization and cross-identity inventory

`corpus.py` folds request instances onto logical endpoints and aggregates by
value, so IDOR/BOLA and BFLA leads fall out of captured traffic. Pure functions,
no target assumptions:

```bash
python3 corpus.py --transactions traffic.json --discovered endpoints.json \
  --value <artifact> -o corpus_inventory.json
```

It provides:
- `normalize_path` — `/users/42` → `/users/{id}` (UUID/hex/number folding, versions kept)
- `endpoint_key` — `METHOD host/normalized/path`
- `flatten_params` — query + flattened JSON/form body dotpaths (`items.0.productId`)
- `subjects` — function, `resource:value` objects, role from JWT claims (read-only decode)
- `inventory` — `cross_role_objects`, `cross_role_functions`, per-value roles/functions
- `value_occurrences` / `untested_endpoints` — pivot from an artifact, and surface never-hit endpoints

Finding fingerprints now use the normalized path, so `/orders/1` and `/orders/2`
collapse to one finding; identities that triggered it are merged as a list.

### Protocol and on-chain depth

`protocol` now sends a correct gRPC reflection request (`list_services` is field
7) over real HTTP/2 with `h2`, and over gRPC-Web in binary/base64 text modes. It
parses the protobuf service list and reports reflection exposure; nothing is
invoked. WebDAV does OPTIONS/PROPFIND plus an anonymous-vs-authenticated
comparison; `PUT`/`MKCOL`/`COPY` stay behind `--protocol
'{"allow_write":true}'`. SMTP CRLF is opt-in (`allow_email`) and only ever uses
reserved `.invalid` recipients.

`defi_adv` now calls a read-only on-chain audit: EIP-1967 implementation/admin/
beacon slots with code checks, `latestRoundData()` health (non-positive answer,
never-updated, stale, unanswered round), `owner()`/`paused()`/`pendingOwner()`/
multisig owners+threshold, discovered `oracle()`/`aggregator()` targets, and
`allowance(holder,spender)` when `DEFI_HOLDER`/`DEFI_SPENDER` are set. It also
flags exposed JSON-RPC (`eth_accounts`, privileged namespaces). Every call is
`eth_call`/`eth_getStorageAt`/`eth_getCode`; no transaction is signed or sent.

### Provenance, exposure, and CVE candidates

Every finding carries a provenance label, separate from confidence:
`tool` (harness request/replay), `import` (nuclei/bbot), `model` (prose only),
or `none` (no request/evidence). Merging a tool-backed replay into an imported
finding keeps `tool`.

`exposure.py` scores internet exposure (30 %), exploitable evidence (30 %),
credential exposure (25 %), and business criticality (15 %). Missing inputs are
reported as coverage, not as safety: the score is renormalized over known
weights and refuses to produce a number when less than 50 % of the total weight
is known.

```bash
python3 exposure.py --findings output/reports/findings_*.json \
  --context exposure-context.json -o output/exposure.json
```

`cve_correlate.py` joins technology observations to a **caller-supplied** CISA
KEV snapshot, with optional FIRST EPSS records. It never fetches feeds. Exact
matches score 0.95, multi-token subsets 0.80, aliases 0.75, and broad
single-token matches 0.45; stale feeds cap confidence at 0.50. Versions are
preserved but not evaluated, so every result stays `unverified-candidate`.

```bash
python3 cve_correlate.py --technologies tech.json --kev kev.json \
  --epss epss.json -o output/cve_correlation.json

python3 harness.py -t https://app.example --kev-feed kev.json \
  --technologies tech.json --exposure-context exposure-context.json -o output
```

Retest dispositions are explicit: `confirmed`, `endpoint_gone`,
`authz_changed`, `inconclusive`, `skipped`, `out-of-scope`. A negative response
is never reported as `fixed`; that requires tool-backed negative evidence.

### Cleanup and credential gates (P1)

Local evidence is protected from accidental cleanup. The defaults cover
`cases/`, `evidence/`, `findings/`, `reports/`, `output/reports/`,
`output/audit*.jsonl`, `.env`, `identities*.json`, `tokens*.json`,
`*credentials*`, `*.pem`, `*.key`, `protected_paths.txt`, and `mission.stop`.
Add engagement-specific paths to `protected_paths.txt`.

```bash
# Dry run (default); refuses protected paths unless --force --confirm.
python3 cleanup.py --path output/scratch --json
python3 cleanup.py --path output/scratch --remove --recursive

# Track non-secret credential metadata; never pass the secret itself.
python3 credentials.py --path output/credentials.json --add \
  --id UmaaasApiToken:... --platform example --permissions view,transact \
  --expires 2027-03-05T00:00:00Z
python3 credentials.py --path output/credentials.json --revoke UmaaasApiToken:...
python3 credentials.py --path output/credentials.json --status --require-revoked
```

Triage can enforce both gates:

```bash
python3 triage.py findings.json -o triage/ --verify-report --case case/ \
  --require-cleanup --ledger output/test_objects.json \
  --require-credentials-revoked --credentials output/credentials.json
```

`--require-cleanup` fails while any test object is `active`;
`--require-credentials-revoked` fails while any credential is live. Expired
credentials count as expired, not live. The credential ledger stores only IDs,
platforms, permissions, timestamps, and redacted notes — never secrets.

### Executable reproduction and claims (P1.3)

Confirmed findings can require a runnable `reproduce.sh` (or `reproduce.py`)
alongside observation/reproduction/impact:

```bash
python3 case_ledger.py evidence case/ --hypothesis H-... \
  --role reproduce --file raw/reproduce.sh
python3 case_ledger.py verify case/ --report --require-reproduce
python3 case_ledger.py verify case/ --reproduce --reproduce-timeout 60 --json
```

`--reproduce` executes only `reproduce` role artifacts for confirmed
hypotheses, from the artifact directory, with a wall-clock timeout; it does not
modify the ledger. `triage.py --verify-report --require-reproduce` enforces the
artifact gate.

Headline counts are re-derived from the code, not trusted from prose:

```bash
python3 verify_claims.py
python3 verify_claims.py --update   # maintainer only
```

`claims.json` currently covers module count, stable-profile count, risk
classes, case roles, tool count, dangerous-tool count, and the number of verify
suites.

### Tool registry and audit-in-report gate (P1.4/P1.5)

`tools.yaml` is the typed catalogue for every module: risk, maturity, scope
requirement, tier, params metadata, and description. The harness refuses a
selected module that is missing from the registry and never dispatches an
unknown tool.

```bash
python3 tools.py --validate
python3 tools.py --tool fileupload
python3 tools.py --mission mission.yaml
```

When a mission or audit log is active, the report is generated only after:
- the audit JSONL hash chain verifies;
- the mission file hash is unchanged;
- the scope file hash is unchanged.

The report includes an `## Audit` section with the chain result, event count,
run IDs, and mission/scope hashes. On failure the harness refuses to generate a
report and exits non-zero.

### Phase and operator coverage (P2.1)

Attack-graph edges carry a kill-chain `phase` and a T3MP3ST-style `operator`
(`Recon`, `Scanner`, `Exploiter`, `Infiltrator`, `Exfiltrator`, `Ghost`,
`Analyst`). The report includes a `## Phase Coverage` table with selected,
observed, theoretical, and inferred counts per phase.

Status meanings:
- `covered` — at least one observed edge.
- `gap` — a selected module maps to the phase, but no observed edge exists.
- `theory-only` — only theoretical/inferred edges exist and the phase was not selected.
- `untested` — no selected module and no graph evidence.

### Curated RedCat skills

`skills/redcat/` contains a small, licensed slice of the RedCat library:
10 MIT/Apache skills copied with notices and 10 reference-only skills replaced
by our own checklists. It is not auto-loaded.

```bash
python3 skills/redcat/route.py --hint "GraphQL BOLA on mutations"
python3 verify_redcat_adoption.py
```

See `skills/redcat/README.md` and `docs/adopted-from.md`.

### State-changing tests (explicit opt-in)

```bash
# write-path authz: allow_state_change + owner object id in the path
python3 harness.py -t https://app.example --scope scope.yaml \
  --identities identities.json --authz authz-write.json --modules authz

# upload -> execution proof (gated by confirm + allow_state_change)
python3 harness.py -t https://app.example --scope scope.yaml \
  --identities identities.json --upload upload.json --modules fileupload
```

### Self-provisioning test accounts

```bash
python3 provision.py -c provision.json -o identities.json --scope scope.yaml
```

API signup + email verification via Mailpit, IMAP, or an HTTP inbox, then
`auth_bootstrap` login. Requires `confirm` and `allow_account_creation`.
CAPTCHA/phone/KYC flows are intentionally manual.

### Request signing (protocol-agnostic)

Identities may carry a `signer` block. Authz (and later flow/race modules) call
one helper before sending, so signing is not tied to a vendor:

```json
{"signer": {"type": "hmac", "secret": {"env": "API_SECRET"},
            "header": "X-Signature"}}
```

```json
{"signer": {"type": "eip712", "private_key": {"env": "OWNER_PK"},
            "domain": {"name": "App", "version": "1", "chainId": 1},
            "types": {"Agent": [{"name": "signer", "type": "address"}]},
            "primary_type": "Agent",
            "message": {"signer": "{address}", "nonce": "{nonce}"},
            "attach": {"body": {"signature": "{signature}"}}}}
```

Built-ins: `hmac` and `eip712` (the latter needs the optional
`eth-account` package). Custom: `"type": "module:function"` with
`fn(config, identity, request) -> request`. Secrets use `{"env": "NAME"}` and
are never written to output.

### Curated default set

```bash
python3 harness.py ... --profile stable
```

Runs only modules with a dedicated suite and lab track record; see
`docs/module-maturity.md`.

### One-command test

```bash
scripts/test_all.sh
# = verify_all.py + eval/eval_run.py
```

### Eval harness (precision / recall)

```bash
python3 eval/eval_run.py --json eval/results.json
```

Starts a local app in vulnerable, fixed, SPA-catch-all and public-data modes,
runs authz, JWT, SQLi, shadow API and LLM scenarios, and scores TP/FP/TN/FN.
A regression is a missed vulnerable case or any fixed-mode/false-positive hit.
See `eval/README.md`.

### SQLi extraction

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --sqli sqli.json --modules sqli
```

Auto-discovers the quote closer (`'`, `')`, `'))`, `"`), comment style and
UNION column count using distinct numeric markers, checks which columns are
reflected, then extracts DB metadata (`version()`, `sqlite_version()`,
`@@version`, `database()`, `current_user`, `user()`, `banner`) only. No table
dumps or user rows. Validated against Juice Shop: `'))` + 10 columns ->
SQLite `3.44.2`.

### CAPTCHA enforcement audit

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --captcha captcha.json --modules captcha
```

Detects reCAPTCHA/hCaptcha/Turnstile, then tests omitted, empty, static and
replayed tokens. Reports only when the action succeeds without a valid
single-use token. It does **not** solve CAPTCHAs.

### WAF-aware payload retries

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --waf waf.json --modules waf
```

Opt-in only (`confirm` + `allow_waf_evasion`). Detects a block response, tries
deterministic mutations, and reports only when the application oracle still
fires. A WAF bypass without proof is not a finding.

### CSRF checks

```bash
python3 harness.py -t https://app.example --scope scope.yaml --modules csrf
```

Passive: flags POST forms without a recognised anti-CSRF token.
Active: `--csrf csrf.json` with `confirm` + `allow_state_change` sends a
forged-Origin request and reports a 2xx as a candidate.

### Methodology playbooks and coverage

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --playbook playbooks/web-api.yaml
```

Playbooks order modules by PTES phase and are validated against the module
registry. Findings carry MITRE ATT&CK techniques and OWASP API Top 10 (2023)
categories; the report adds an ATT&CK tactic table and an API1-API10
`finding / tested / not tested` table.

Shipped: `web-api`, `cloud-identity`, `network`, `defi-web3`, `lab-full`.
Sources and license notes: `docs/methodology-sources.md`.
Engagement scoping / rules of engagement: `docs/engagement-roe.md`.

### Attack paths and identity graphs

Reports are generated even when a scan finds nothing, so a clean result still
delivers methodology coverage and an empty path set.

Every report includes `## Inferred Attack Paths` and an
`attack_paths_<ts>.json` artifact. Edges cite the finding that produced them;
connector edges are marked `inferred`.

External identity graphs are supported:

```bash
python3 bloodhound_ingest.py ./bh-data -o graph.json \
  --owned ALICE@CORP.LOCAL

python3 harness.py -t https://app.example --scope scope.yaml \
  --modules cors --graph-input graph.json
```

`bloodhound_ingest.py` parses SharpHound/BloodHound JSON offline, builds
member/ACE/session edges, and extracts shortest paths from owned principals to
Domain Admins / Enterprise Admins.

### Read-only cloud identity inventory

```bash
python3 harness.py -t https://graph.microsoft.com --scope scope.yaml \
  --modules cloud_id --cloud-id cloud.json
```

GET-only Entra/Graph checks: organization, users, groups, applications,
service principals, role assignments, guest invitation policy. Reports
over-permission as `MEDIUM` with counts only; no user data is dumped and no
writes are attempted.

### Cheatsheet-derived payloads

SQLi/XSS/SSRF payload patterns and the API wordlist include curated entries
from PayloadsAllTheThings and SecLists (MIT). Attribution:
`docs/cheatsheet-sources.md`.

### nmap / rustscan ingest

```bash
python3 nmap_ingest.py scan.xml -o nmap_findings.json \
  --assets assets.json --endpoints endpoints.txt
```

Parses nmap XML or rustscan text, writes an asset inventory and HTTP
endpoints, and matches known-vulnerable versions to CVEs as **candidate**
findings (manual PoC still required).

### API path wordlist

```bash
python3 harness.py -t https://api.example --scope scope.yaml \
  --api-wordlist wordlists/api.txt --modules paths
```

Read-only GET probing with soft-404 control; reports reachable (2xx),
protected (401/403) and redirecting paths. `wordlists/b2.txt` contains the
Backblaze B2 operations.

### OOB callbacks (blind SSRF / blind injection)

```bash
python3 harness.py -t https://target.example --scope scope.yaml \
  --oob-auto --oob-server oast.pro --modules ssrf
```

Starts `interactsh-client`, injects a unique URL, and reports **CRITICAL** only
when an actual callback arrives carrying the token. Confirmed classes:
blind SSRF, blind XXE, SVG XXE, ImageMagick MVG fetch, Host-header injection,
stored/blind XSS (configured stored fields), AI tool-use exfiltration, and
OAuth `redirect_uri` acceptance.
Without `--oob-auto`, `--oob <domain>` keeps the old “probe sent” behaviour.

For local labs (no external service), use a local listener:

```bash
python3 harness.py -t http://127.0.0.1:8080/WebGoat/xxe/blind \
  --scope scope.yaml --modules injection \
  --oob-local --oob-local-port 8888 \
  --oob-local-url http://host.docker.internal:8888
```

`--oob-local` binds an HTTP listener and records callbacks. Tokens ending in
`-dtd` are answered with an exfiltrating external DTD, so a target that resolves
parameter entities produces a second callback. Use `--oob-local-url` when the
target reaches the listener through a container host gateway.

### Request capture (HAR)

```bash
python3 harness.py -t https://target.example --scope scope.yaml \
  --modules injection --dump-requests audit.har
```

Writes every guarded request/response as a HAR 1.2 file. Authorization,
Cookie, `X-Api-Key`, token-like query parameters, and password-like body fields
are redacted, so the file can be opened in Burp or browser devtools without
leaking session material.

### LLM / RAG checks

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --ai ai.json --modules ai
```

For AI tool-use exfiltration, add an `exfil` block to the AI config; the model
is prompted to fetch an OOB URL and the finding is reported only on callback.

For stored XSS:

```bash
python3 harness.py -t https://target --scope scope.yaml \
  --oob-auto --xss xss.json --modules xss
```

Checks OpenAI-compatible model listing, chat endpoint reachability, and RAG
source exposure. A system-prompt leak is reported only when a non-guessable
anchor repeats **verbatim in two fresh sessions**; injection compliance alone
is not a finding. `allow_prompt: true` is required before any chat/RAG request.

### Context-aware XSS

```json
{
  "confirm": true,
  "allow_payload": true,
  "allow_state_change": false,
  "browser": true,
  "endpoints": [
    {"method": "GET", "path": "/search", "param": "q"}
  ]
}
```

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --xss-context xss.json --modules xss_context
```

The module injects a benign marker, classifies the reflection (HTML text,
quoted/unquoted attribute, comment, tag block, script block, JS string,
template literal, URL attribute, XML), then tries payloads for that context.
It reports **HIGH/confirmed** only when headless Chrome observes the dialog;
otherwise an unescaped executable reflection is **MEDIUM/candidate**. JSON
responses are skipped because they are not an executable document without a
browser-side sink. POST form checks require `allow_state_change`.

### Multi-reflection / HPP XSS

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --xss-multi multi.json --modules xss_multi
```

Sends two-parameter reflection pairs (`p`/`q`) or repeated-parameter HPP
fragments, requires every fragment to appear, then confirms the combined
vector in headless Chrome. Example config:

```json
{"confirm": true, "allow_payload": true, "browser": true,
 "endpoints": [
   {"path": "/search", "params": ["p", "q"]},
   {"path": "/search", "hpp_param": "p"}
 ]}
```

### Runtime DOM XSS

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --dom-xss dom.json --modules dom_xss
```

Loads each query/hash variant in headless Chrome and watches for a dialog.
Covers `location.search`, `location.hash`, and `innerHTML` sinks that never
appear in the server response. Requires Chrome/Playwright.

```json
{"confirm": true, "allow_payload": true, "browser": true,
 "endpoints": [{"path": "/", "param": "q"}, {"path": "/", "hash": true}]}
```

### Stored XSS via uploads

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --upload-xss upload.json --modules upload_xss
```

Uploads a filename payload and an SVG with `onload`, then loads the retrieval
URL in Chrome. Reports HIGH only on execution; otherwise a candidate. Uploads
require `allow_upload: true`.

### Command injection

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --cmd-injection cmd.json --modules cmd_injection
```

Proves injection with a unique `echo`/`printf` canary in the response, then
falls back to a 5-second timing oracle. LaTeX injection (`\input`, `\write18`)
is opt-in with `"latex": true`. POST/JSON endpoints require
`allow_state_change`.

Optional `"headers"` at the top level supplies session/auth headers, and an
endpoint-level `"body"` object carries extra form/JSON fields (for example a
required `Submit` button). Use a lab or owned account cookie; do not commit it.

For endpoints that call `exec`/`spawn` directly without a shell, set
`"direct": true` and choose a `baseline`/`control` that exists (for example
`echo harness-baseline`). The module then tests `id`, `cat /etc/passwd`, and
`uname -a`, and reports **CRITICAL** only on strong command output.

### Dependency confusion

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --dep-confusion dep.json --modules dep_confusion
```

Reads exposed `package.json`, `requirements.txt`, `composer.json`, `Pipfile`,
and `.npmrc`, extracts private-looking package names, and checks the public
registry. A 404 on a private scoped name is a HIGH candidate. Registry hosts
must be in scope; the module reports blocked lookups rather than bypassing the
guard.

### Run artifacts

Each run writes, beside the findings:

- `threat_model_<ts>.json` — attacker profiles, trust boundaries, attack
  surface, severity calibration
- `test_objects.json` / `test_objects.csv` — every identifier the assessment
  created on the target, with cleanup status
- `attack_paths_<ts>.json` — inferred graph paths

The report renders Threat Model, Coverage Outcomes, Test Objects, and RCE
Escalation Paths sections automatically. Secrets are filtered out of the
object ledger.

Threat-model overrides live in the scope so the assessor can add business
context the harness cannot infer:

```yaml
assessment:
  threat_model:
    critical_assets: ["tenant orders", "withdrawal balance"]
    attacker_profiles: ["Malicious tenant admin"]
    trust_boundaries: ["Tenant A -> Tenant B"]
    assumptions: ["tenant id is server-derived"]
    exclusions: ["no mobile app"]
    severity_notes: ["BOLA read across tenants is critical"]
    severity_calibration:
      HIGH: "client-defined high"
```

### Coverage outcomes

Negative results need evidence:

```bash
python3 harness.py -t https://api.example --scope scope.yaml \
  --outcomes outcomes.json --modules authz
```

```json
{"outcomes": [
  {"surface": "GET /api/orders/1", "risk_area": "BOLA read",
   "outcome": "ruled_out",
   "evidence": "tester received 403 on the owner object"},
  {"surface": "POST /api/upload", "risk_area": "stored XSS",
   "outcome": "needs_follow_up",
   "evidence": "retrieval page requires a browser session"}
]}
```

Allowed outcomes: `no_issue_found`, `ruled_out`, `not_applicable`,
`needs_follow_up`. The last three require evidence. Outcomes are saved in
`coverage.json` and rendered as `## Coverage Outcomes`.

### RCE escalation paths

Every report maps observed primitives to the nine checklist classes:
dependency confusion, upload, SQLi, LFI, SSRF, XXE, command injection,
deserialization, and SSTI. The section states which class was observed and what
must be verified next; it does not claim RCE without proof.

### CSP audit

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --modules csp
```

Parses `Content-Security-Policy` and reports `unsafe-inline`, wildcard,
`data:`, `unsafe-eval`, broad schemes, missing `object-src`/`base-uri`/
`frame-ancestors`, and nonce/hash allowlisting. Optional `--csp` selects paths
and headers.

### Shadow API inventory

```bash
python3 harness.py -t https://api.example --scope scope.yaml \
  --shadow shadow.json --modules shadow_api
```

Diffs live routes against every reachable OpenAPI spec and probes legacy
version segments for auth regressions (GET only). Reports undocumented routes
and old-version endpoints that still execute.

Reports are redacted by default (`Authorization`, cookies, JWTs, cloud keys,
private keys); use `--no-redact` only for private local artifacts.

### Source-assisted review

```bash
python3 src_audit.py ./wp-content/plugins/acme -o src_findings.json
```

Flags PHP command/eval/unserialize/LFI sinks, WordPress `$wpdb` concatenation,
JS HTML sinks, Python pickle/shell, and embedded secrets with file:line
evidence for manual review. `discover_http.py`
harvests HTML, inline JS, same-origin bundles and lazy chunks (webpack/Vite
manifests), OpenAPI, GraphQL and sitemaps into `endpoints.txt`, `routes.json`
(method + path + transport + parameter candidates), `authz.json`, and
`graphql_fields.json`. `triage.py` deduplicates and writes one candidate report
per finding plus a summary; every report is stamped for manual verification.

### Privileged-staging field lessons

`docs/privileged-staging-field-lessons.md` records generic source-audit
lessons for same-UID TOCTOU/confused-deputy bugs where a user-writable staging
file or directory is later consumed by a privileged command (`sudo cp`,
`install`, `tee`, package-manager config/hook/scriptlet consumers, etc.). It
covers primitive separation (CWE-367 // CWE-345 // CWE-494), same-UID versus
cross-UID scope, safe stubbed-root reproduction, nonce-verified evidence, and
disclosure hygiene. Target details and exploit code from pending reports are
deliberately not stored there.

### DeFi incident training (2025-2026)

The harness can ingest public incident/PoC repositories into a **metadata-only**
corpus and a set of distilled skills:

```bash
# 1. clone the upstreams outside the harness (default path)
git clone --depth 1 https://github.com/Zero-Defense-Labs/DeFiHackLabs \
  /tmp/opencode/defi_training/repos/DeFiHackLabs
git clone --depth 1 https://github.com/kismp123/DeFi-Security-Incident \
  /tmp/opencode/defi_training/repos/DeFi-Security-Incident
git clone --depth 1 https://github.com/BenBktech/learn-evm-attacks \
  /tmp/opencode/defi_training/repos/learn-evm-attacks

# 2. ingest only 2025-2026 (default) and generate the corpus + skills
python3 defi_training.py ingest --repos /tmp/opencode/defi_training/repos
python3 defi_training.py stats
python3 verify_defi_training.py

# 3. route a task hint to a skill
python3 skills/defi/route.py --hint "oracle manipulation in a lending vault"
```

Outputs: `knowledge/defi_training/incidents.jsonl` (metadata only),
`stats.json`, `solidity_rules.json`, `SOURCES.md`, and
`skills/defi/<class>/SKILL.md` (20 classes). The derived Solidity rules are
also in `src_audit.py` (`sol-*`). Use `--since/--until` to change the year
window.

Two upstreams have **no licence**; the corpus stores facts/paths only and the
skills are written by us. Do not paste upstream PoCs into the harness; link to
them in the report.

### Off-chain auth field lessons

`offchain` checks four classes that contract-only reviews miss (distilled from
authorized Web3 frontend/API reviews, see
`docs/defi-offchain-field-lessons.md` and `skills/defi/offchain-auth/SKILL.md`):

- client-supplied digest/signature replay (server trusts `txDataHash` instead
  of recomputing the EIP-712 hash from the stored payload);
- unauthenticated control/fork/threshold APIs (capability URLs are not auth);
- public JS bundle RPC provider keys, with opt-in read-only anonymous/spoofed
  `Origin` validation (masked keys, no admin calls);
- REST/WS auth parity and object query-parameter BOLA (`?user_address=`).

```bash
# passive public-JS RPC key scan (read-only, no config required)
python3 harness.py -t https://app.example --scope scope.yaml --modules offchain

# full config; state-changing tests require confirm + allow_state_change
python3 harness.py -t https://app.example --scope scope.yaml \
  --modules offchain --offchain offchain.json -o output/
```

Provider validation sends only `eth_chainId` and requires the provider host in
scope. Config schema is documented in `modules/offchain_authz.py`.

## Identity model

Every authenticated module (`authz`, `graphql_authz`, `openapi_drive`) shares
one contract:

```json
{"identities": {
  "owner": {
    "headers": {"Authorization": "Bearer <token>"},
    "cookies": {"session": "..."},
    "path_vars": {"key": "..."},
    "query": {"tenant": "..."},
    "body_vars": {"project": "..."}
  },
  "tester": { "...": "..." }
}}
```

Paths substitute `{key}`, query merges, JSON bodies substitute exact
`"{project}"` values. Any value may be `{"env": "NAME"}` so secrets stay out of
files.

## Schema-driven OpenAPI testing

```bash
python3 harness.py -t https://api.example --modules openapi_drive \
  --openapi examples/openapi.json \
  --identities identities.json
```

Parses the spec, builds a valid request per operation from path/query/body
schemas, and drives protected operations with owner/tester/anonymous. Tester or
anonymous JSON-equivalent to the owner baseline is CRITICAL. Public operations
(no security requirement) are skipped; mutating methods need
`allow_state_change`.

## Safety rails

- `--scope FILE` — YAML/JSON with `in_scope` (or `mode: open` for an explicit
  unscoped assessment), `exclude` (wildcards allowed), and an optional ISO
  `window`. Every HTTP request is checked at a single
  `requests.Session.request` guard before it is sent; out-of-scope explicit
  targets exit **2** without scanning. A closed or not-yet-open window exits 2.
  Omitting both `--scope` and `--unscoped` exits 2.
- `--unscoped` / `--no-scope` — explicit opt-out of the in-scope host allowlist
  for authorized open pentests/vulnerability discovery. Private and loopback
  ranges are allowed; guards, exclusions, window, rate limit, stop file,
  budget, audit, and risk gates remain active.
- `--max-rps N` — global token bucket across all modules.
- `--trace` — print one line per HTTP hop: method, scheme/host/path, query
  parameter names (not values), and status. Redirects are shown as separate hops.
- Raw-socket modules are covered by the DNS/socket `connect`/`sendto` guards.
  External binaries are best-effort: recon passes explicit targets and filters
  staging files, but a binary's own redirects/providers are outside Python's
  visibility.

## API recon, evidence, scanners, and source audit

The harness also includes clean-room adaptations of selected ARTEX skills:

- **API recon** — `discover_http.py` emits `api_static.txt`, `routes.txt`,
  `chunkmap.txt`, `param_candidates.json`, `params_merged.json`,
  `frontend_routes.json`, and `site_map.json`. `--runtime-config FILE` accepts
  api-recon style mock auth cookies/localStorage, endpoint stubs and
  response-code neutralisation. MPA crawling: `spider_mpa.py`. Permission-tree
  restoration helpers: `extract_route_map.py` and `build_perm_tree.py`. See
  `skills/api-recon/SKILL.md`.
- **API security** — `playbooks/api-security.yaml` orders the API testing
  phases across existing modules; checklist in `skills/api-security/SKILL.md`.
- **Finding evidence** — `evidence.py` stores content-addressed HAR traffic
  snapshots, separates facts from findings, requires verbatim report quotes,
  versions bindings, and fails closed on proof. `triage.py` accepts
  `--require-traffic-evidence --evidence evidence`. See
  `skills/finding-evidence/SKILL.md`.
- **nuclei / bbot** — `nuclei_scan.py` and `bbot_recon.py` build policy-gated
  commands (`--dry-run` works without the binaries) and ingest JSONL output
  into candidate leads + intel with provenance `import`. See
  `skills/nuclei-scan/SKILL.md` and `skills/bbot-recon/SKILL.md`.
- **Code audit** — `src_audit.py --inventory FILE` writes an input inventory
  and shared-defense catalog; production-only exclusions and additional
  API/infra rules are enabled by default. See `skills/codeaudit/SKILL.md`.

## Modules

`recon` subdomain/host/port discovery · `creds` git/env/backup/admin/source-map/
swagger/health · `cors` · `framework` Spring/Laravel/Django/Rails/WP/Drupal/
Struts/Log4Shell · `protocol` gRPC/WebDAV/SMTP/JSONP/HTTP2 · `cloud` IMDS/ECS/
K8s/Docker/GraphQL · `websocket` · `fileupload` · `business_logic` · `injection`
(XSS/SQLi/XXE/SSTI/traversal/CRLF) · `xss_context` · `xss_multi` · `dom_xss` · `upload_xss` · `csp` · `cmd_injection` · `dep_confusion` · `ssrf` · `idor` · `auth` · `api_advanced` ·
`infra` · `race` · `deser` · `oauth` · `cache_poison` · `nextjs_rce` ·
`defi` / `defi_adv` / `defi_poc` (Foundry, gated) · `offchain` · `agent_binding` · `authz` ·
`objects` ·
`race_engine` · `graphql_authz` · `flow_engine` · `ssrf_proof` · `jwt_audit` ·
`discovery` · `oauth_flow` · `oidc` (Keycloak/OIDC metadata, redirect_uri,
CORS) · `database` (exposed Redis/Mongo/ES/CouchDB/Memcached + SQL banners) ·
`baas` (Firebase/Supabase anonymous data exposure, rules proof) ·
`mobile` (static APK/IPA) · `recon_api` (passive CT/RDAP/DNS/Shodan) ·
`subdomains` · `ports` · `tls` · `vhost` (active recon) ·
`coverage_fuzz` · `openapi_drive`.

### Seeded endpoints

```bash
python3 harness.py -t https://api.example \
  --endpoints endpoints.txt --modules cors
```

One path or URL per line. CORS tests seeded endpoints first and skips its broad
sweep when seeds are supplied.

### Agent binding

Payload-driven by default (you sign, the harness submits) or local EIP-712
signing with a key read from an env var. Three gates: `allow_state_change`,
`target_address` must be in `owned_addresses`, endpoint must be in scope.

```bash
python3 harness.py -t https://api.example \
  --modules agent_binding --agent-payload actions.json --agent-profile ticko
```

Profiles live in `profiles/` (`ticko`, `hyperliquid`, `_template`); capture new
ones from the target's bundle and verify against `ecrecover` before use.

### Authorization testing (where criticals live)

Multi-identity differential testing for BOLA/IDOR, BFLA/privilege escalation,
and unauthenticated access. You supply identities you control:

```json
{"identities": {
  "owner":  {"headers": {"Authorization": "Bearer <account A>"}},
  "tester": {"headers": {"Authorization": "Bearer <account B>"}},
  "admin":  {"headers": {"Authorization": "Bearer <admin>"}}}}
```

```json
{"allow_state_change": false,
 "requests": [
   {"method": "GET", "path": "/api/orders/1", "expect": "owner_only"},
   {"method": "GET", "path": "/api/admin/users", "expect": "admin_only"}]}
```

```bash
python3 harness.py -t https://api.example --modules authz \
  --identities identities.json --authz requests.json
```

A CRITICAL requires the tester/anonymous response to be JSON-equivalent to the
owner/admin baseline. HTML shells that return 200 for everything are downgraded
to MEDIUM, not called critical. Mutating requests are skipped unless
`allow_state_change` is true.

### Object factory (autonomous BOLA/IDOR)

Instead of supplying an object id, let the harness create one as the owner and
test it as the tester:

```json
{
  "confirm": true,
  "allow_state_change": true,
  "owner": "owner",
  "tester": "tester",
  "anonymous": true,
  "create": {"method": "POST", "path": "/api/orders",
             "json": {"sku": "TEST", "qty": 1},
             "id_path": "id", "expect": [200, 201]},
  "read":   {"method": "GET", "path": "/api/orders/{id}"},
  "update": {"method": "PATCH", "path": "/api/orders/{id}",
             "json": {"qty": 2}},
  "delete": {"method": "DELETE", "path": "/api/orders/{id}"},
  "cleanup": true
}
```

```bash
python3 harness.py -t https://api.example --modules objects \
  --identities identities.json --objects objects.json
```

Flow: create as owner → read as owner → read as tester → anonymous read →
tester update → tester delete → owner cleanup. Requires `confirm` and
`allow_state_change`, two distinct identities, and attempts cleanup on every
path.

Identities may carry a `signer` block; the module applies `signing.py` before
each request. For Ticko-style wallet actions, use
`signers.ticko_action:sign` with `action_tag` and `action_fields`:

```json
{"signer": {"type": "signers.ticko_action:sign",
            "private_key": {"env": "TICKO_A_PK"},
            "chain_id": 84257, "profile": "ticko",
            "action_tag": "CancelOrder",
            "action_fields": ["order_id"],
            "target_address": "0x..."}}
```

For public-read APIs, set `"read_public": true`; for signed APIs that return
`{"code":"0"}`, set `"success_codes": ["0"]`. `delete_accept_is_proof` treats a
successful tester cancel/delete as proof when the object id came from the
owner’s create response. A CRITICAL read requires the tester body to be JSON-equivalent to the
owner baseline; write/delete findings require the owner's later read to reflect
the change or the object to disappear.

### Race / TOCTOU (double-spend, limit bypass)

Barrier-synchronized burst against a stated invariant ("at most one redemption
succeeds"). The scope guard stays on; only the rate limiter is disabled for the
burst, because serialization would destroy the race.

```bash
python3 harness.py -t https://api.example --modules race_engine \
  --race examples/race.json
```

`examples/race.json` sends 8 concurrent `POST /api/redeem` with
`expect_successes: 1`; more than one success is CRITICAL. `allow_state_change`
must be true or the module refuses outright.

Add `"sync": "last-byte"` (config or per request) for raw-socket last-byte
synchronization: open N connections, send all but the final byte, barrier, then
send the final byte on each. Raw sockets bypass the requests guard, so the host
is checked against the scope explicitly. This aligns arrival at the application,
not just request start.

### GraphQL field-level authz

```bash
python3 harness.py -t https://api.example --modules graphql_authz \
  --identities examples/identities.json --graphql examples/graphql.json
```

Runs owner/tester/anonymous against each query, compares the returned `data`
object, and flags tester-equal or anonymous-equal data as CRITICAL. Mutations
are skipped without `allow_state_change`. `"introspect": true` adds the schema
type count as an INFO finding.

Optional `relay` and `pagination` sections add:

- Relay global-ID decode, adjacent-ID enumeration, and cross-account/anonymous
  node checks
- `first`/`last`/`limit`/`offset`/`pageSize` growth checks against a configured
  `max_expected`, with object-count evidence

```bash
python3 harness.py -t https://api.example --modules graphql_authz   --identities examples/identities.json   --graphql examples/graphql-pagination.json
```

### Stateful business logic

```bash
python3 harness.py -t https://api.example --modules flow_engine \
  --flow examples/flow.json
```

Executes a multi-step flow with variable extraction, then violates it: skip a
required step (payment), mutate a numeric field (negative amount), or replay.
A final step that still succeeds is CRITICAL. Baseline runs are controls when
mutations are the tests, so a normal success is not a false positive.

### SSRF proof

```bash
python3 harness.py -t https://api.example --modules ssrf_proof \
  --ssrf examples/ssrf.json
```

Proves SSRF by extracting a cloud credential/token (AWS IMDSv1/v2, GCP, Azure)
and redacting it in the report. A metadata marker without credentials is HIGH.
Blind SSRF is not claimed without an OOB listener; `--oob` reports that a probe
was sent.

For webhook fields, use the main `ssrf` module with `--webhook`:

```bash
python3 harness.py -t https://api.example --modules ssrf   --webhook examples/ssrf-webhook.json --oob-auto --allow-risk state_change
```

It substitutes the URL into JSON body fields such as `url`, `webhook_url`, or
nested paths like `callback.url`, then confirms via OOB or metadata content in
the response. POST/PUT/PATCH is gated by both `allow_state_change: true` in the
config and the mission risk approval.

### JWT audit

```bash
python3 harness.py -t https://api.example --modules jwt_audit \
  --jwt-audit examples/jwt.json
```

A valid token is the baseline; an anonymous request proves auth is required; then
alg=none, stripped signature, expired exp, role/is_admin tamper, kid traversal,
and jku injection are replayed. An accepted forged token returning the baseline
JSON is CRITICAL.

### Novel-finding engine (the honest "0day" path)

```bash
python3 harness.py -t https://api.example --modules discovery \
  --discovery examples/discovery.json
```

Mutation fuzzing with differential anomaly detection: numeric boundaries, type
swaps, field deletion, and privileged-field additions. Flags mass-assignment
echo (CRITICAL), 5xx with stack/SQL detail (HIGH), accepted-where-baseline-
rejected (HIGH), and negative/zero on an original field (HIGH).

It does not discover a 0day on demand. Novel bugs come from unexpected state and
type handling; this engine surfaces **candidates**. Every one needs manual
confirmation before it is a vulnerability.

### OAuth flows

```bash
python3 harness.py -t https://api.example --modules oauth_flow \
  --oauth examples/oauth.json
```

Six `redirect_uri` variants (attacker host, suffix, userinfo, scheme-relative,
traversal, query-next) detect code issuance off-origin; missing `state` is HIGH;
PKCE S256 followed by a token exchange without `code_verifier` is CRITICAL. The
token exchange is gated by `allow_state_change`.

### OIDC / Keycloak metadata

```bash
python3 harness.py -t https://app.example --modules oidc
```

Follows the app's login redirect to recover the realm and client ID, fetches the
realm's `/.well-known/openid-configuration`, and reports weak grants, missing
PKCE S256, undersized signing keys, unvalidated `redirect_uri`, and CORS
reflection. Read-only: it never registers a client or exchanges a code. CORS is
only HIGH when the endpoint actually sets a cookie; bearer-token endpoints are
reported LOW.

### Exposed datastore audit

```bash
python3 harness.py -t https://app.example --modules database
python3 harness.py -t https://app.example --modules database \
  --database database.json
```

Read-only checks for Redis, MongoDB, Elasticsearch, CouchDB, Memcached, MySQL,
PostgreSQL, and MSSQL. NoSQL/cache services are reported only when a
metadata-only command succeeds without authentication (`PING`/`INFO`,
`listDatabases`, `_all_dbs`, `stats`). SQL ports are reported as INFO because a
reachable port is not a vulnerability; no credentials are tried. The module
never writes, never changes configuration, and never reads documents.

`database.json` is optional: `{"hosts": ["db.example"], "ports": [6379, 9200],
"timeout": 4}`. Without it, target hostnames are probed on the default ports.

### Mobile package audit

```bash
python3 harness.py --modules mobile --mobile mobile.json
```

Offline static audit of APK/IPA files. Android: parses binary or plain
`AndroidManifest.xml`, reports debuggable/backup/cleartext flags, exported
components without permissions, network-security-config weaknesses, and
hardcoded URLs/keys/JWTs/private keys. iOS: checks `Info.plist` ATS/debug flags,
URL schemes, and package strings. It never installs or runs the app. See
`mobile.json` with `{"paths": ["app.apk"], "max_file_mb": 20}`.

### Passive recon API

```bash
python3 harness.py -t example.com --modules recon_api \
  --recon-api recon.json
```

Certificate transparency (crt.sh), RDAP, DNS (`dig`), and optional Shodan
(`SHODAN_API_KEY`). Writes `recon_out/recon_api_<domain>.json` plus
`subdomains.txt`, which `discover_http.py -f` can consume. It does not probe the
discovered hosts; that is the active stage.

### Active recon modules

```bash
python3 harness.py -t example.com --modules subdomains \
  --subdomains subdomains.json
python3 harness.py -t example.com --modules ports --ports ports.json
python3 harness.py -t example.com --modules tls --tls tls.json
python3 harness.py -t https://203.0.113.10 --modules vhost --vhost vhost.json
```

- `subdomains` — DNS brute-force with wildcard detection (`*.example.com` must
  be in scope, not just `example.com`).
- `ports` — TCP connect scan plus banners and TLS certificate expiry.
- `tls` — certificate subject/issuer/SAN/expiry, hostname coverage, protocol,
  and verification failures.
- `vhost` — `Host`-header differential; candidates must pass the scope check.

All four are read-only, rate-limited, and write a JSON inventory under
`recon_out/` by default.

### Offline web3 wallet utility

```bash
python3 scripts/web3_wallet.py generate --count 2 --out wallets.json
python3 scripts/web3_wallet.py derive --key 0x...
python3 scripts/web3_wallet.py create2 --sender 0x... --salt 0x... --init-code 0x...
python3 scripts/web3_wallet.py sign-typed --key 0x... --data eip712.json
```

Throwaway keys, EIP-55 addresses, CREATE/CREATE2 addresses, and EIP-712
signatures for signature-replay fixtures. No network. Flash-loan simulation
stays in `defi_poc` (`FORK_RPC` + `ALLOW_FOUNDRY=1`, financial risk gate).

### Task-hint routing

```bash
python3 harness.py --plan --hint "next.js middleware bypass"
python3 harness.py -t https://app.example --modules auto \
  --hint "exposed redis and elasticsearch"
```

`planner.py` scores the hint against the harness's own module catalog and prints
the top matches with the signals that matched. `--modules auto` runs those
modules (the normal scope, mission, and risk gates still apply). No network
traffic is generated by planning.

### Coverage-guided fuzzing

```bash
python3 harness.py -t https://api.example --modules coverage_fuzz \
  --coverage examples/coverage.json
```

AFL-style feedback without instrumentation: a response signature (status +
normalized body hash + content type) is the coverage proxy; new signatures join
the corpus and get mutated further. A deterministic hot set runs first, then the
random corpus loop. Flags mass-assignment echo, 5xx detail, accepted-where-
rejected, and negative values. Coverage stats are printed, not reported as
findings.

### Methodology and sources

- Invariant-first criticals (threat model → invariants → entry points):
  `pashov/ai-web3-security` → `pashov/skills` (x-ray).
- Evidence-first operation, explicit authorization and approval boundaries:
  `zgsfsec/Full-Chain-Sentinel-System` (`docs/security.md`).
- Race timing: barrier synchronization here; last-byte/single-packet sync is a
  proxy-level technique and is left to the operator.
- Payload/query templates: `examples/` (placeholder tokens only; no live
  credentials).

## Tests

```bash
python3 verify_all.py
```

132 behavioural and integration suites: every module has a positive fixture and
a negative control. Includes CLI → dispatch → finding → report end-to-end,
scope/egress enforcement, mission/risk/audit gates, executable reproduction,
claims verification, and independent EIP-712 signature recovery.

Local lab validation results and open items: `docs/validation.md`.

## Bug bounty reality check

This is a **triage and coverage accelerator**, not an autonomous bug-finder.

- Detectors are heuristics. Verify every finding by hand before reporting.
- It does not do authenticated multi-role testing (IDOR across roles, business
  logic, privilege escalation) — pass `--jwt` for token-scoped checks, but the
  interesting bugs usually need manual work.
- Many programs forbid automated scanning or reject scanner output outright.
  Read the rules; a scoped, rate-limited run is not the same as permission.
- Coverage is broad and shallow. The value is in the differential logic that
  has tests, and in what you do with the findings afterward.

## Layout

```
harness.py        dispatcher, report generation
auth_bootstrap.py log in, emit identities.json
discover_http.py  endpoints/OpenAPI/GraphQL -> seed configs
triage.py         dedupe findings -> candidate reports
identity.py       shared identity contract (headers/cookies/path/query)
scope.py          scope guard + origin-bound headers + rate limiter
targets.py        generic target/auth manifest
corpus.py         transaction normalization + cross-identity inventory
provenance.py     tool/import/model/none evidence labels
exposure.py       exposure score with coverage floor
cve_correlate.py  KEV/EPSS technology correlation
modules/          one file per attack class
profiles/         EIP-712 protocol profiles
verify_*.py       behavioural/integration suites (132 in verify_all.py)
verify_all.py     the gate
claims.json       re-derived headline counts
verify_claims.py  claims gate
tools.py/tools.yaml typed tool registry + capability tiers
protected.py/cleanup.py  protected artifacts + safe cleanup
credentials.py    non-secret credential lifecycle ledger
scope.example.yaml
```
