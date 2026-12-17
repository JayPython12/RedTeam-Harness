# Sources and licence status

The corpus is **metadata-only**. No upstream Solidity or Markdown is
vendored in this repository. Facts extracted: date, protocol, chain,
loss, class labels, source path, commit and URL.

| Corpus | Repository | Licence | Commit |
|---|---|---|---|
| DeFiHackLabs | [Zero-Defense-Labs/DeFiHackLabs](https://github.com/Zero-Defense-Labs/DeFiHackLabs) | NOASSERTION | `e2cc0be81925` |
| DeFi-Security-Incident | [kismp123/DeFi-Security-Incident](https://github.com/kismp123/DeFi-Security-Incident) | NOASSERTION | `65d12c54ccf2` |
| learn-evm-attacks | [BenBktech/learn-evm-attacks](https://github.com/BenBktech/learn-evm-attacks) | MIT | `54c1ec34b03d` |

## Why metadata only

- `Zero-Defense-Labs/DeFiHackLabs` declares **no licence**. Do not copy
  its PoCs into this repository; use the path/URL in a finding.
- `kismp123/DeFi-Security-Incident` declares **no licence**. Do not copy
  its write-ups; the table/root-cause field is treated as a short fact.
- `BenBktech/learn-evm-attacks` is **MIT**; its entries are still kept as
  metadata for a uniform schema. If you reuse its code, keep the MIT
  notice and the upstream `LICENSE`.

## Refresh

```bash
git -C /tmp/opencode/defi_training/repos/DeFiHackLabs pull --ff-only
python3 defi_training.py ingest --repos /tmp/opencode/defi_training/repos
python3 defi_training.py verify
```

Keep the raw clones **outside** the harness (the default path is
`/tmp/opencode/defi_training/repos`).
