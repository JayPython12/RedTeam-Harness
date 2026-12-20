---
name: bbot-recon
description: Policy-gated bbot recon runner and event-graph ingestion that
  separates in-scope assets/leads from third-party intel by scope_distance.
---

# bbot-recon (harness adaptation)

Use `bbot_recon.py` with an explicit scope (`--scope` or `--unscoped`).

```bash
# Passive zero-touch mode: seeds only (-s), no target probes
python3 bbot_recon.py run -t example.test --scope scope.yaml \
  --policy passive --name passive-subdoms -o bbot-output --dry-run

# Active-safe mode when the program permits active scanning
python3 bbot_recon.py run -t example.test --scope scope.yaml \
  --policy active-safe --modules sslcert,robots --name host-deep --dry-run

# Ingest scan output/event graph
python3 bbot_recon.py ingest bbot-output/passive-subdoms/output.json \
  --scope scope.yaml --output bbot-output/findings.json \
  --intel bbot-output/intel.json
```

## Gates

- Passive mode uses `-s` seeds only and permits passive modules only.
- `--no-deps` and `-om json,txt` are always passed; `kitchen-sink` is refused.
- Loud modules require `--policy loud` and an explicit `--modules` list.
- Ingestion routes `scope_distance == 0` assets/leads separately from
  `scope_distance > 0` intel and email addresses; out-of-scope events never
  become assets or findings.
- `FINDING`/`VULNERABILITY` events become candidate leads with
  `provenance=import`; replay them independently with `evidence.py`.
