# P0 safety layers

This page documents the safety/evidence layers added after reviewing T3MP3ST
and V3SP3R. The design is clean-room: patterns and interfaces were adopted, not
their AGPL/GPL code.

## Files

| File | Purpose |
|---|---|
| `scope.py` | host scope, scope lock, rate limit, request/DNS/TCP/UDP/browser egress guard |
| `mission.py` | machine-readable ROE: authorization, allowed risk/modules, stop file, budget |
| `risk.py` | module/action risk classification |
| `audit.py` | append-only, hash-chained action audit log |
| `mission.example.yaml` | mission template |
| `verify_risk.py`, `verify_audit.py`, `verify_mission.py`, `verify_egress_guard.py`, `verify_p0_harness.py` | behavioural tests |

## Run

```bash
python3 mission.py --mission mission.yaml --validate --summary
python3 risk.py --module fileupload --mission mission.yaml

python3 harness.py -t https://app.example --mission mission.yaml \
  --audit output/audit.jsonl --modules cors,graphql_authz -o output

python3 audit.py --path output/audit.jsonl --verify --summary
```

`mission.yaml` implies its `scope:`. A differing `--scope` is refused. A stop
file present at startup fails preflight; it is checked before every DNS lookup,
socket connect, HTTP request, browser route, and between modules.

## Risk classes

`read`, `oob`, `credential`, `state_change`, `financial`, `destructive`,
`exfil`.

Permission checks are exact sets, not thresholds. `--allow-risk` adds a CLI
approval and writes a `risk_approval` audit event; the mission's own approvals
still apply. Modules that are read-only until configured (`fileupload`,
`authz`, `race_engine`, `csrf`, `xss`, ...) escalate to `state_change` when
their JSON config is supplied. Unknown modules default to `state_change`.

## Egress guard

`scope.py` patches:

- `requests.Session.request`
- `socket.getaddrinfo` (host check + resolved-address filtering)
- `socket.socket.connect` / `connect_ex`
- `socket.socket.sendto` / `sendmsg` (UDP/ancillary targets)
- Playwright route helpers (`guard_playwright_context`,
  `guard_playwright_context_async`, `check_url`)
- `guarded_subprocess_run` for network binaries (best effort)

Private, loopback, link-local, reserved, multicast, and unspecified addresses
are denied unless the host is an explicit IP literal in `in_scope` or the scope
sets `allow_private: true`. A public hostname resolving only to private
addresses is blocked (DNS-rebinding defense).

## Audit log

Each event is JSON with `prev_hash` and `hash`; verification recomputes the
chain. Parameters are hashed, request targets have secret query values
redacted, and structured results/metadata have secret-looking keys replaced
with `[redacted]`. An audit failure is reported at the end of a run but does
not change the traffic decision.

## Known limits

- The subprocess guard is argument-based; it cannot inspect a binary's internal
  network behavior. `modules/recon.py` passes explicit `targets=` and filters
  its staging files before `httpx`/`nmap`/`whatweb`/`wafw00f` read them, but the
  binaries themselves may still follow redirects or contact their own data
  providers (crt.sh, subfinder, amass, gau, waybackurls). Prefer HTTP/client
  tools where possible.
- Direct `socket.connect(hostname)` performs a guarded resolution before the
  C-level resolver, but a DNS-rebinding race between validation and connect is
  still theoretically possible. Pin IPs for high-assurance work.
- Browser modules have their own route guards; new browser code should use
  `scope.check_url` or `guard_playwright_context`.
- A mission does not replace written authorization or legal review.

## P1 local artifact controls

`protected.py` / `cleanup.py` protect cases, evidence, reports, audit logs,
identities, tokens, credentials, keys, the protection manifest, and the mission
stop file. Deletion of a protected path requires both `--force` and
`--confirm`; directories also require `--recursive`.

`credentials.py` records only non-secret credential metadata (ID, platform,
permissions, expiry, status, redacted notes). It drops secret-looking fields
and redacts `token=...`/`Bearer ...` text. `triage.py --require-cleanup` and
`--require-credentials-revoked` turn the test-object and credential ledgers into
report gates.

## P1.3 executable reproduction and claims

`case_ledger.py evidence --role reproduce --file raw/reproduce.sh` records a
runnable proof for a confirmed hypothesis. `verify --report
--require-reproduce` gates on its presence; `verify --reproduce` runs it from
the artifact directory with a wall-clock timeout and reports stdout/stderr
hashes. It is explicit because it executes evidence.

`verify_claims.py` re-derives module, stable-profile, risk-class, case-role,
tool, dangerous-tool, and verify-suite counts from code and compares them with
`claims.json`. `claims.json` is tracked; `--update` is the maintainer path.

## P1.4 typed tool registry

`tools.yaml` covers every module in `harness.MODULES` with risk, maturity,
scope requirement, tier, params metadata, and description. `tools.py
--validate` fails if a harness module is missing or an unknown tool is present.
The harness loads `tools.yaml` by default when present, rejects registry
mismatches, and uses the registry risk (never lower than the config-aware
module risk) for mission approval.

## P1.5 audit-in-report gate

Before generating a report, the harness verifies the audit hash chain, the
mission file hash, and the scope file hash. Any mismatch or broken chain
refuses report generation and exits non-zero. The report includes an
`## Audit` section with chain status, event count, run IDs, and the mission and
scope hashes.

## P2.1 phase/operator coverage

Attack-graph edges carry a kill-chain `phase` and an operator label
(`Recon`, `Scanner`, `Exploiter`, `Infiltrator`, `Exfiltrator`, `Ghost`,
`Analyst`). `attack_graph.phase_coverage()` compares selected modules against
observed/theoretical/inferred edges and the report renders a `## Phase
Coverage` table. `gap` highlights a selected phase with no observed evidence;
`theory-only` highlights inferred-only phases; `untested` means neither.

## Target/auth manifest

`targets.yaml`/`targets.py` describe arbitrary URLs, environments, auth modes,
and named roles without program-specific logic. Secrets are resolved from
`*_env` variables. Single-target auth is applied to the shared session and role
headers generate an `identities.json`; multi-target runs with different auth
modes are warned because the harness uses one session per invocation.
