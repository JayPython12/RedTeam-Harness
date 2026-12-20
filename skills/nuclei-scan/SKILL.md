---
name: nuclei-scan
description: Policy-gated nuclei template scanning and JSONL lead ingestion.
  Template matches are candidate leads, never confirmed findings.
---

# nuclei-scan (harness adaptation)

Use `nuclei_scan.py` with an explicit scope (`--scope` or `--unscoped`).

```bash
# Build/inspect the safe command first (works without nuclei installed)
python3 nuclei_scan.py run -t https://app.example --scope scope.yaml \
  --policy active-safe --name baseline --out nuclei-out/baseline.jsonl --dry-run

# Run when nuclei + pinned templates are installed
NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
  python3 nuclei_scan.py run -t https://app.example --scope scope.yaml \
  --policy active-safe --name baseline --out nuclei-out/baseline.jsonl

# Ingest JSONL without printing raw matches into context
python3 nuclei_scan.py ingest nuclei-out/baseline.jsonl --scope scope.yaml \
  --output nuclei-out/findings.json
```

## Gates

- `--policy passive` refuses nuclei (use passive recon or single checks).
- `active-safe` defaults to critical/high/medium, excludes
  `dos,intrusive,fts,fuzz,brute-force,network,headless,oast`, always passes
  `-duc -ni -nc -stats`, and clamps rate to `scope.max_rps`.
- `-dast`, loud tags and `-update-templates` are refused unless explicitly
  allowed (`--policy loud` for `-dast`; update flags are always forbidden).
- Ingestion bounds line/file size and records, dedupes, filters out-of-scope
  matches, and writes candidate findings with `provenance=import`.
- Reproduce each interesting match and bind exact traffic through `evidence.py`
  before reporting.
