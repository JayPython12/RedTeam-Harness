# RedCat adoption notes

Source reviewed: <https://github.com/aels/redcat> (commit at review time,
2026-12-07). RedCat's integration glue is MIT; its bundled library keeps each
upstream skill's own license and provenance (`NOTICE.md`,
`library/LICENSES.tsv`). The work described here did **not** copy library skill
text or RedCat code; the existing `skills/redcat/copied/` slice is the place
where MIT/Apache-2.0 skills are stored with notices. The items below are
clean-room implementations of the underlying ideas, written against our own
module catalog and verified with our own tests.

## Adopted

| RedCat idea | Our implementation | Why |
|---|---|---|
| Deterministic hint -> technique routing (`route.py`, 15 routers) | `planner.py`, `--hint`, `--plan`, `--modules auto` | 55 modules is too many to choose by hand; routing is local, explainable, and produces no traffic. || Database service domain (`techniques/database.md`) | `modules/database.py` | Real gap: we had SQLi detection but no unauthenticated datastore exposure checks. |
| Metadata-only proof instead of exploitation | Redis `PING`/`INFO`, Mongo `listDatabases`, ES `GET /` + `_cluster/health`, CouchDB `_all_dbs`, Memcached `stats` | Proves exposure without dumping documents, writing keys, or changing config. |
| Evidence gates and case ledger | Already present: `case_ledger.py verify --report` requires observation + reproduction + impact | No change needed; RedCat's gate and ours agree. |
| Scope-first execution | Already present: `scope.py`, `mission.py`, `--require-lock` | No change needed. |

`skills/redcat/route.py` routes a hint to the curated skill/checklist docs.
`planner.py` routes a hint to executable harness modules. They are separate on
purpose: reading a skill never starts traffic, and selecting a module never
loads a large document.

## Deliberately not imported

- **The 1687-skill library.** Bulk import would add license/provenance debt,
  context bloat, and a second source of truth. Individual skills are read only
  when a hypothesis needs them.
- **AD / lateral movement / evasion / C2 / reversing / wireless / hardware
  routers.** These are outside this harness's web/API/DeFi authorization model
  and would need different scope, tooling, and safety gates.
- **`--default-act` ambiguity mode.** Our missions already require an explicit
  scope and risk allowlist; silently acting on ambiguity is the wrong default
  for bounty work.

## Maintenance

- `planner.py` hints must stay aligned with `harness.MODULES`; the planner test
  asserts every suggested name exists in the catalog.
- `database` checks must remain read-only. Any future write/config command
  belongs behind `allow_state_change` and a separate risk class.
- Re-check the RedCat license/NOTICE before adopting any specific library
  skill text; the MIT grant covers only RedCat-authored glue.
