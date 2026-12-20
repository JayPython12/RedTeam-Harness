---
name: codeaudit
description: White-box source audit workflow: production-only scope, input
  inventory, shared defense catalog, forward sink candidates with dispositions,
  and static PoC evidence.
---

# Code Audit (harness adaptation)

Use `src_audit.py` for a deterministic first pass and inventory artifact. It
never treats a candidate as confirmed; static findings carry
`proof_basis=static-analysis-unexecuted`.

```bash
# Findings + input inventory + shared-defense catalog
python3 src_audit.py ./src -o src_findings.json \
  --inventory src_inventory.json \
  --include .py,.js,.ts,.php,.conf
```

## Scope rules

- Default excludes tests, docs, fixtures, generated/minified code, vendored
  directories, build output and packaging config. Use `--include-nonproduction`
  only when you intentionally want those files.
- Infrastructure configuration is in scope when it changes trust boundaries
  (CORS wildcard + credentials, trusted forwarded headers, debug mode).

## Inventory and gates

`src_inventory.json` contains:

- `entrypoints`: route decorators/calls with method, path, file and line
- `input_sources`: request/parameter source sites
- `defense_catalog`: auth, sanitizer, CSRF, CORS and ORM defenses shared across
  files
- `files_scanned` and a reminder that each entrypoint needs an explicit
  disposition: traced, tested safe, or eliminated with cited evidence

Before reporting a candidate, verify all three gates: reachable in production,
attacker-controlled input reaches the sink, and the attacker gains a new
capability. Prefer executing a local PoC; otherwise label static traces
unexecuted and treat the finding as potential, not confirmed.
