# T3MP3ST adoption ledger

T3MP3ST (`elder-plinius/T3MP3ST`) is **AGPL-3.0**. Nothing here is copied
source: the entries below are design patterns reimplemented in this harness.

## Already adopted (clean-room)

| Pattern | Where |
|---|---|
| Scope / rules-of-engagement gate | `scope.py`, `mission.py` |
| Risk classes + explicit approval | `risk.py`, `--allow-risk` |
| Kill-chain phases + operator coverage | `attack_graph.py`, `--phase-coverage` |
| Hash-chained audit log | `audit.py` |
| Claim validation / re-derived counts | `claims.json`, `verify_claims.py` |
| Evidence-first reproduction gate | `case_ledger.py --require-reproduce`, `retest.py` |
| Out-of-band callback correlation | `oob.py` (interactsh client) |
| False-positive suppression | `noise.py` |
| Identity/resource attack graph | `attack_graph.py`, `bloodhound_ingest.py` |
| Playbooks / methodology coverage | `methodology.py`, `playbooks/` |
| Transaction normalization + cross-identity inventory | `corpus.py` |
| Generic target/auth manifest | `targets.py`, `targets.yaml` |
| Read-only on-chain state audit | `modules/defi_depth.py` |
| Real gRPC/gRPC-Web framing, WebDAV authz | `modules/protocol_depth.py` |
| Request signing (HMAC, EIP-712) | `signing.py` |
| Redaction | `redact.py`, `audit.py` |

## Adopted in the latest batch

1. **Provenance labels** — `provenance.py`, written into every normalized
   finding (`tool` / `import` / `model` / `none`) and rendered in the report.
   Merging prefers the strongest source.
2. **Exposure score with a known-weight floor** — `exposure.py`, with coverage
   and confidence reported separately and no score below 50 % known weight.
3. **Retest dispositions** — `retest.py` now emits `confirmed`,
   `endpoint_gone`, `authz_changed`, `inconclusive`, `skipped`, and
   `out-of-scope`; absence is never `fixed`.
4. **Target-header origin binding** — `targets.py` + `scope.py` apply auth only
   to the exact scheme/host/port, let explicit headers win, strip them on
   cross-origin redirects, reject transport headers, and scope-check every
   redirect hop.
5. **CVE/KEV/EPSS correlation** — `cve_correlate.py` with a caller-supplied
   snapshot, confidence tiers, staleness cap, dedupe, and
   `unverified-candidate` status.

## Deliberately not adopted

| Feature | Reason |
|---|---|
| Multi-agent LLM operator swarm | This harness is deterministic and program-agnostic; model orchestration would add nondeterminism and cost |
| 50+ model registry / provider routing | Out of scope |
| Ed25519 skill signing | Relevant only if we ship third-party skill packs; our playbooks are local and reviewed |
| Honeytoken manager | Useful for internal red teams, not external bounty scope |
| Slack/Discord/SIEM alert delivery | CLI/report workflow does not need a webhook fan-out |
| Mission recovery snapshots | The harness is a single-run CLI, not a long-lived daemon |
| Tool-call repair / reflection boundary | No LLM tool-call surface |
| DFIR toolkit, web UI, browser extension | Separate products |
| 20k-rule corpus | We ship a small reviewed rule set instead |

## License rule

Read their docs for architecture, then write our own implementation and tests.
Do not copy code, comments, docs, or fixtures from the AGPL repository.
