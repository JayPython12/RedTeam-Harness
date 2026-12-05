# Review: The BlackHAT Roadmap

Source: <https://github.com/SagarBiswas-MultiHAT/The-BlackHAT-roadmap> (reviewed
2026-12-04, `main` at the time of review).

Code is MIT; documentation is CC BY-SA 4.0. The repository is a **curriculum**,
not a scanner or a toolkit: eight phases, ~44,900 lines of Markdown, diagrams,
and a small `payloads/` tree of C/Rust implant examples. There is no web/API
test engine to port.

## What is actually in it

| Part | Content | Useful to this harness? |
|---|---|---|
| `phases/PHASE_1.md` | Web security syllabus: recon, SQLi, XSS, CSRF/CORS, SSRF, XXE, auth, IDOR, logic, upload, SSTI, smuggling, race, WebSocket, GraphQL, API Top 10, prototype pollution, cache, OAuth, deserialization, clickjacking, SPA, LLM, chaining | Mostly already implemented, usually deeper, in `modules/` |
| `phases/PHASE_6.md` §4 | Pre-engagement questionnaire, ROE, report structure, debrief, purple team, re-test | **Adopted as a checklist** in `docs/engagement-roe.md` |
| `phases/PHASE_6.md` §§1–3, 5–7 | Physical entry, social engineering, OPSEC, implants, TSCM, ADCS | Out of scope; deliberately not adopted |
| `phases/PHASE_2–5.md` | Network/AD, binary exploitation, malware, C2, 0-day research | Out of scope for a web/API harness |
| `field-guides/Tools_Inventory.md` | ~300 tools with links | Already covered by `docs/cheatsheet-sources.md` and `docs/methodology-sources.md` |
| `field-guides/MITRE_ATT&CK_Quick_Reference.md` | Tactic/technique tables | Already covered by `knowledge.py` and `methodology.py` |
| `payloads/` | C/Rust loaders, PEB traversal, shellcode | Not applicable; no need to vendor offensive binaries |

## Overlap check

The Phase 1 final checklist is a useful independent prompt. Mapping it against
the module registry:

| Checklist class | Harness coverage |
|---|---|
| SQLi (UNION, blind, time, OOB) | `injection`, `sqli_extract`, `oob` |
| Command injection | `command_injection`, `rce_paths` |
| XSS (reflected, stored, DOM, blind, CSP) | `xss_context`, `xss_multi`, `dom_xss`, `blind_xss`, `upload_xss`, `csp_audit` |
| CSRF / CORS | `csrf`, `cors` |
| SSRF (basic, blind, OOB) | `ssrf`, `ssrf_proof`, `oob` |
| XXE (in-band, OOB, upload) | `injection`, `fileupload` |
| Auth, JWT, MFA/CAPTCHA | `auth`, `jwt_audit`, `oauth_flow`, `oauth_sso`, `captcha` |
| IDOR / BOLA / BFLA | `authz`, `idor`, `object_factory`, `graphql_authz`, `openapi_drive` |
| Business logic / races | `business_logic`, `flow_engine`, `race_engine`, `race_smuggling` |
| Path traversal / LFI | `injection`, `path_probe` |
| File upload | `fileupload`, `upload_xss` |
| SSTI | `injection` |
| Request smuggling / desync | `desync` |
| WebSocket | `websocket_attacks` |
| GraphQL | `graphql_authz`, `api_advanced` |
| API Top 10 | `api_advanced`, `api_auth_bypass`, `shadow_api`, `methodology.py` |
| Prototype pollution / clickjacking | `api_advanced`, `csp_audit` |
| Cache poisoning / deception | `cache_poison` |
| OAuth/OIDC | `oauth_flow`, `oauth_sso` |
| Deserialization | `deserialization` |
| SPA/framework | `framework_misconfig`, `dom_xss`, `nextjs_rce` |
| LLM integration | `ai_app`, `agent_binding` |
| Chaining | `attack_graph`, `rce_paths` |

No missing scanner capability justified new code. The roadmap is theory-first;
its examples use PortSwigger/DVWA/Juice Shop, which the eval labs already model.

## What was adopted

1. **Engagement scoping and ROE checklist** — `docs/engagement-roe.md`.
   The questionnaire/ROE structure was adapted (not copied verbatim) from Phase
   6 §4.1–4.5. It is written around the fields `scope.py` already enforces:
   authorization, in/exclude scope, window, rate limit, state-change opt-in,
   data handling, stop conditions, report/close-out, re-test.
2. **Coverage cross-check** — the Phase 1 checklist above is now a second
   opinion on module coverage; it confirmed the registry is broad and exposed
   no code-level gap worth adding.
3. **Reporting discipline** — the report/debrief/re-test checklist reinforces
   the harness's existing rule that a clean run still produces a report, and
   that candidate results must stay labelled as candidates.

## What was deliberately not adopted

- Physical entry, badge/RFID cloning, tailgating, drone recon, social
  engineering and vishing scripts: outside an authorized web/API engagement,
  and easy to misuse.
- OPSEC/anonymity, anti-forensics, log clearing, C2 and implant payloads:
  not needed for a scoped assessment and contrary to the harness's auditability.
- Any verbatim documentation: the docs are CC BY-SA 4.0, so the repository
  adopts structure and checklists with attribution instead of copying text.

## Bottom line

Treat it as a study roadmap and a pre-engagement checklist source, not as a
tool to fork. The one concrete gap it identified for this repository was
engagement/ROE documentation, which is now covered.
