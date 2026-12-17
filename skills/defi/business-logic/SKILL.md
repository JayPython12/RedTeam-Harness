# Business-logic and accounting

**Class:** `business-logic`  
**2025-2026 corpus:** 160 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Break an invariant the protocol assumes (fee, reward, migration, dividend, cap, health) without a generic memory-safety bug.

## Where it lives

fee calculation, reward accrual, migration, dividend snapshots, caps, liquidation health, share accounting.

## Source-review signals

- fee formula missing a unit/scale
- reward snapshot at the wrong time
- migration copies balances without settling
- cap checked before/after the wrong variable
- health checked before the state change

## Proof plan (Foundry fork)

Model the invariant in Foundry; run the sequence; assert the invariant breaks and the attacker profits or a user is locked out.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the invariant is intentionally loose; an admin/keeper is expected to correct it.

## Remediation

State the invariant, check it after the state change, add a fuzz/invariant test.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-07-03 | DeFi-Security-Incident | Hinkal (zk-SNARK confidential-transaction / shielded-pool layer for stablecoins; deployed on Ethereum, Solana, Tron) `2026/2026-07-03_Hinkal_ProoflessDepositBypass_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-07-03_Hinkal_ProoflessDepositBypass_ETH.md) |
| 2026-04-29 | DeFi-Security-Incident | Aftermath Finance (Perpetuals module, Sui) `2026/2026-04-29_AftermathFinance_BusinessLogic_Sui.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-29_AftermathFinance_BusinessLogic_Sui.md) |
| 2026-04-28 | DeFi-Security-Incident | JUDAO Token `2026/2026-04-28_JUDAOToken_BusinessLogic_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-28_JUDAOToken_BusinessLogic_BSC.md) |
| 2026-04-28 | DeFi-Security-Incident | JetonRouter `2026/2026-04-28_JetonRouter_BusinessLogic_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-28_JetonRouter_BusinessLogic_ETH.md) |
| 2026-04-13 | DeFi-Security-Incident | OpenUSDT (oUSDT) / Hyperlane Warp Routes `2026/2026-04-13_OpenUSDT_HyperlaneWarpRoute_USDC_USDT_Arbitrage_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-13_OpenUSDT_HyperlaneWarpRoute_USDC_USDT_Arbitrage_ETH.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
