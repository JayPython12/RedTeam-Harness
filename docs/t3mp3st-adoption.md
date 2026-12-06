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

## Worth adopting next

1. **Provenance labels.** Add `provenance` to every finding:
   `tool` (harness request/replay), `import` (nuclei/bbot), `model` (none here),
   `none`. A finding without a reproducible request is not confirmed. Low
   effort, makes the existing `confidence` field honest.
2. **Exposure score with known-weight floor.** Normalize internet exposure,
   exploitable evidence, credential exposure, and business criticality to 0–1;
   report coverage and confidence separately; refuse to score below 50 % known
   weight. Prevents missing evidence from looking like safety. Medium effort.
3. **Retest dispositions.** Replace the single `stale` bucket with explicit
   `confirmed`, `fixed` (tool-backed negative only), `endpoint_gone`,
   `authz_changed`, and `inconclusive` (timeout / marker missing / ambiguous).
   Absence of a finding must never be reported as remediation. Low effort.
4. **Target-header origin binding.** Apply manifest auth headers only to the
   exact scheme/host/port origin, strip them on cross-origin redirects, and
   reject transport-level headers (`Host`, `Content-Length`, `Connection`,
   `Transfer-Encoding`). High safety value, low effort.
5. **CVE/KEV/EPSS correlation.** Join technology observations to a
   caller-supplied CISA KEV snapshot and optional EPSS records, with
   `unverified-candidate` status and `not-evaluated` version ranges. Never
   present a KEV match as a verified vulnerability. Medium effort; feeds must
   be ingested, not fetched at scan time.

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
