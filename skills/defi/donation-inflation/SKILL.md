# Donation / share-price inflation

**Class:** `donation-inflation`  
**2025-2026 corpus:** 11 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Prove that a donation (or a first deposit) changes the share price so the next user mints too few shares, or a redeemer extracts too much.

## Where it lives

ERC4626/4626-like vaults, lending markets with empty markets, reward pools.

## Source-review signals

- `totalSupply()==0` special case with 1:1 shares
- `totalAssets` from `balanceOf(this)`
- no virtual shares / dead shares / decimals offset
- `convertToShares` rounding down

## Proof plan (Foundry fork)

Fork: first deposit 1 wei, donate, second depositor mints 0 (or redeems at an inflated price); assert the victim loss.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

OpenZeppelin virtual shares/offset, seeded dead shares, internal `totalAssets` tracking (Morpho/Euler style).

## Remediation

Virtual shares/offset, dead shares, internal accounting, deposit caps.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-17 | DeFi-Security-Incident | SEA (Arbitrum) `2026/2026-05-17_SEA_SameTxSpotQuoteRedemption_ARB.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-17_SEA_SameTxSpotQuoteRedemption_ARB.md) |
| 2026-04-13 | DeFi-Security-Incident | Dango (DeFi Protocol — perps + AMM on T.E.A.M Blockchain) `2026/2026-04-13_Dango_BridgeCrossChain_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-13_Dango_BridgeCrossChain_ETH.md) |
| 2026-03-17 | DeFi-Security-Incident | dTRINITY (dLEND) `2026/2026-03-17_dTRINITY_PrecisionLoss_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-17_dTRINITY_PrecisionLoss_ETH.md) |
| 2026-03-15 | DeFi-Security-Incident | Venus Protocol `2026/2026-03-15_Venus_THE_BorrowBehalf_Donation_Attack.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-15_Venus_THE_BorrowBehalf_Donation_Attack.md) |
| 2026-02-22 | DeFi-Security-Incident | YieldBlox DAO `2026/2026-02-22_YieldBlox_PriceDependency_Stellar.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-02-22_YieldBlox_PriceDependency_Stellar.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
