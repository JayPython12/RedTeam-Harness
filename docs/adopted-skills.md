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
