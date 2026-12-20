# Adopted external skills

Methodology adopted from **Claude-BugHunter** (elementalsouls/Claude-BugHunter,
MIT). No code copied verbatim; the harness implements the ideas in Python.

| Skill | Harness adoption |
|---|---|
| `hunt-shadow-api` | `modules/shadow_api.py` — spec diff, version-segment probing, legacy auth regression |
| `hunt-spa-api` | `discover_http.py` — bundle/chunk crawl, route/method/param inventory, runtime capture |
| `hunt-api-misconfig` | `coverage_fuzz.py` — mass assignment, prototype fields, privileged echo |
| `evidence-hygiene` | `redact.py` — token/cookie/key masking in reports |
| `triage-validation` | `retest.py` + `findings.py` — confirmed/stale state, fingerprints |
| `hunt-xss` | `modules/blind_xss.py` — OOB-confirmed stored/blind XSS |
| `hunt-llm-ai`, `hunt-rag-vector` | `modules/ai_app.py` — model listing, run-twice anchor gate, RAG source exposure |
| `hunt-nextjs`, `hunt-fintech-graphql` | partial coverage in `nextjs_rce`, `graphql_authz` |
| `eval` harness | `eval/eval_run.py` - local vulnerable/fixed app, TP/FP/TN/FN scoring |


## ARTEX adaptations

Clean-room Python adaptations of selected ARTEX methodology/skills (AGPL-3.0
reference only; no source copied verbatim):

| Skill | Harness adoption |
|---|---|
| `api-recon` | `discover_http.py` api-recon artifacts, runtime mock config, `spider_mpa.py`, `extract_route_map.py`, `build_perm_tree.py` |
| `api-security` | `playbooks/api-security.yaml` + `skills/api-security/SKILL.md` |
| `finding-evidence` | `evidence.py` + `triage.py --require-traffic-evidence` |
| `nuclei-scan` | `nuclei_scan.py` policy-gated runner/ingest |
| `bbot-recon` | `bbot_recon.py` policy-gated runner/ingest |
| `codeaudit` | `src_audit.py` inventory/defenses + API/infra rules |
