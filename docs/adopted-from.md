# Adopted from external projects

This harness borrows **process and data-model ideas**, not whole tool
codebases. Where upstream content is copied, it is permissively licensed and
kept under `skills/redcat/` with the license text and a `SOURCE.md`.

## RedCat (`aels/redcat`)

RedCat is a hypothesis-driven red-team framework with a case ledger, a scope
entry gate, a report exit gate, and a large curated skill library. We adopted
the evidence discipline and a small skill slice.

| Adopted | Where |
|---|---|
| Append-only hypothesis/evidence/verdict ledger | `case_ledger.py` |
| SHA-256 evidence artifacts and report exit gate | `case_ledger.py`, `triage.py --verify-report` |
| Scope lock + entry gate | `scope.py` (`--lock`, `--verify-lock`, `--amend`), `harness.py --require-lock` |
| Observed vs theoretical vs inferred chain edges | `attack_graph.py` |
| Curated skill index, router, provenance | `skills/redcat/` |
| Volume-gated skill promotion (concept) | planned: `docs/knowledge/` pipeline |
| `curl_cffi`/curl-impersonate transport | planned: `http_client.py` |
| Tool fallback chain | planned: `tools.py --toolcheck` |

**Licensing:** RedCat's glue is MIT; the bundled library retains upstream
licenses. We copied only MIT/Apache-2.0 skills. AGPL-3.0, no-license,
unavailable-license, and deliberately size-limited methodology skills are
**reference only** and replaced by our own distilled checklists.

## PathScout (`oxben10/PathScout`)

PathScout is a Burp/Jython extension that watches traffic for sensitive paths
and maps each hit back to its source reference. We adopted the data model, not
the UI.

| Adopted | Where |
|---|---|
| `pattern -> source` watchlist model | planned: `wordlists/watchlist.csv` |
| `source` field on path/discovery findings | planned: `path_probe.py`, `discovery.py` |
| Passive proxy-log matcher / optional Burp integration | planned: `integrations/burp/` |
| CSV import/export | planned |

PathScout has no clear license file, so its code is not copied.

## Gist (`oxben10/8a907d00d251b3489d3a301c096a3305`)

The gist describes a three-stage **Report → Knowledge Record → Skill** pipeline
with strict “not mentioned” extraction, observed vs theoretical relationships,
and a volume gate.

| Adopted | Where |
|---|---|
| Knowledge-record schema (roles, triggers, evidence, impact) | planned: `docs/knowledge/records/*.json` |
| Observed vs theoretical relationship status | `attack_graph.py` edge/path `status` |
| Confirmation-evidence gate | `case_ledger.py` (observation/reproduction/impact) |
| Volume-gated skill promotion | planned: `build_skill.py` |
| Report URL log / skip already processed | planned |

## ARTEX (`BaaRai/ARTEX`, AGPL-3.0)

ARTEX's skill library informed the following clean-room harness adaptations.
No AGPL source was copied verbatim; where upstream scripts were used as a
methodology reference, equivalent code was written for this repository.

| ARTEX skill / idea | Harness adaptation |
|---|---|
| `api-recon` | `discover_http.py` artifact outputs + webpack/Vite chunk refs, `runtime_harvest.py --runtime-config` credential-free stubs/neutralization, `spider_mpa.py`, `extract_route_map.py`, `build_perm_tree.py`, `skills/api-recon/` |
| `api-security` | `playbooks/api-security.yaml`, `skills/api-security/SKILL.md` |
| `finding-evidence` | `evidence.py` (facts, content-addressed HAR snapshots, versioned bindings, verbatim report quotes, fail-closed goal proof), `triage.py --require-traffic-evidence`, `skills/finding-evidence/` |
| `nuclei-scan` | `nuclei_scan.py` (policy-gated command builder/runner + bounded JSONL ingestion), `skills/nuclei-scan/` |
| `bbot-recon` | `bbot_recon.py` (passive/active-safe/loud command gates + scope_distance ingestion), `skills/bbot-recon/` |
| `codeaudit` | `src_audit.py` production-only exclusions, added web/API/config rules, route/input/defense inventory (`--inventory`), `skills/codeaudit/` |

Verification: `verify_api_recon.py`, `verify_evidence.py`,
`verify_scanner_ingest.py`, `verify_codeaudit.py`, `verify_methodology.py`.

## What we deliberately did not adopt

- RedCat's full 1,687-skill library (context cost, licensing, off-domain
  AD/C2/evasion content).
- PathScout's Jython/Swing code (no license; UI is Burp-specific).
- RedCat's automatic tool installation without consent or `--default-act`
  ambiguity mode.
- The gist's full three-stage process as a mandatory step for every finding.

## Verification

```bash
python3 verify_case_ledger.py
python3 verify_scope_lock.py
python3 verify_triage_gate.py
python3 verify_attack_graph.py
python3 verify_redcat_adoption.py
```
