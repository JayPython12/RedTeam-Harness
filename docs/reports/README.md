# Findings and reports

This is the canonical, tracked location for confirmed findings:

```
docs/reports/<title>-<date>.md
docs/reports/evidence/<flow-config, harness-log, ...>
```

Each report links to machine artifacts under `docs/reports/evidence/` by
repository-relative path, never `/tmp`.

Raw engagement material stays under the gitignored `findings/` namespace; only
reviewed, redacted reports and evidence are promoted here. Confirmed findings
are tagged at the commit that lands the report (`v<X.Y>-<class>`); candidates
are not tagged and carry `confidence: candidate` in the report.

Confirmed reports:

- [`negative-total-2026-12-12.md`](negative-total-2026-12-12.md) — negative
  order total accepted at checkout (CRITICAL, Juice Shop lab)
- [`checkout-race-2026-12-12.md`](checkout-race-2026-12-12.md) — concurrent
  checkout creates duplicate orders (CRITICAL, Juice Shop lab)
- [`harvest-first-depositor-2026-12-12.md`](harvest-first-depositor-2026-12-12.md)
  — first-depositor share inflation in Harvest `VaultV1`/`VaultV2` (CRITICAL
  code-level PoC; the live zero-supply vaults found use an older 0.5.16
  implementation, so confirm program scope before submitting)
