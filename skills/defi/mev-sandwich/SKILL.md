# MEV / sandwich / front-running

**Class:** `mev-sandwich`  
**2025-2026 corpus:** 4 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Show a predictable value transfer that a searcher can capture by ordering around a victim.

## Where it lives

swaps without slippage, oracle updates, liquidations, auctions, reward claims.

## Source-review signals

- `minAmountOut == 0`
- oracle update in a separate tx from the trade
- auction price reset by the first buyer
- liquidation bonus visible in the mempool

## Proof plan (Foundry fork)

Fork: simulate the victim and the sandwich in the same block; assert the searcher profit and victim loss.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

private mempool/protected RPC; slippage bound tight; the value is below gas.

## Remediation

Slippage bounds, commit-reveal, batch auctions, private order flow.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-03-06 | DeFi-Security-Incident | MoltEVM `2026/2026-03-06_MoltEVM_mEVM_FakeSpawnerMint_Base.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-06_MoltEVM_mEVM_FakeSpawnerMint_Base.md) |
| 2025-06-25 | DeFi-Security-Incident | MEV Bot 0xB5CB05 (BSC Arbitrage Bot) `2025/2025-06-25_MEVBot_0xB5CB05_AccessControl_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-06-25_MEVBot_0xB5CB05_AccessControl_BSC.md) |
| 2025-02-11 | DeFi-Security-Incident | FourMeme `2025/2025-02-11_FourMeme_PoolCreationFrontrun.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-02-11_FourMeme_PoolCreationFrontrun.md) |
| 2025-02-07 | DeFi-Security-Incident | ADACash (Cashverse) `2025/2025-02-07_ADACash_SlippageProtection_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-02-07_ADACash_SlippageProtection_BSC.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
