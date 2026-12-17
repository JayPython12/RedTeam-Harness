# DeFi training corpus (2025-2026)

**292 incidents** · 20 classes · 3 sources

| Source | Incidents |
|---|---|
| DeFi-Security-Incident | 178 |
| DeFiHackLabs | 107 |
| learn-evm-attacks | 7 |

| Class | Incidents |
|---|---|
| `business-logic` | 160 |
| `access-control` | 34 |
| `oracle-price-manipulation` | 33 |
| `flashloan` | 26 |
| `liquidation-bad-debt` | 21 |
| `dos` | 19 |
| `unchecked-input` | 19 |
| `arbitrary-call` | 17 |
| `rounding-precision` | 14 |
| `token-mechanics` | 14 |
| `donation-inflation` | 11 |
| `delegatecall` | 8 |
| `bridge` | 7 |
| `governance` | 6 |
| `slippage` | 6 |
| `signature-replay` | 5 |
| `private-key` | 5 |
| `reentrancy` | 5 |
| `mev-sandwich` | 4 |
| `initialization` | 1 |

## Files

- `incidents.jsonl` - one metadata record per incident.
- `stats.json` - counts by class/source/year/chain.
- `solidity_rules.json` - rules derived for `src_audit.py`.
- `SOURCES.md` - attribution and licence status.

## Use

1. `python3 defi_training.py stats` - see the current distribution.
2. Open `skills/defi/<class>/SKILL.md` for the matching surface.
3. Run `python3 src_audit.py <target> --include .sol` for the source pass.
4. Confirm on a fork; the corpus is a hypothesis source, not proof.
