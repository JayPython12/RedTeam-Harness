# Liquidation / bad debt

**Class:** `liquidation-bad-debt`  
**2025-2026 corpus:** 21 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Prevent a liquidation, over-liquidate, or leave the protocol with unbacked debt.

## Where it lives

health factor, liquidation threshold, bonus, grace/expiry, oracle, collateral cap.

## Source-review signals

- health checked before the state change
- bonus not included in the max repay
- stale price at liquidation
- partial liquidation that restores health incorrectly
- no bad-debt socialization

## Proof plan (Foundry fork)

Fork: drop the collateral price, liquidate, assert the protocol's shortfall or the agent's over-loss.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the liquidation is admin/keeper-gated and the oracle is robust.

## Remediation

Post-state health check, include the bonus, TWAP oracle, bad-debt socialisation.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-16 | DeFi-Security-Incident | LendingHookV3 (Uniswap V4 hook-based lending) `2026/2026-05-16_LendingHookV3_SameTxLiquidationPricing_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-16_LendingHookV3_SameTxLiquidationPricing_ETH.md) |
| 2026-03-15 | DeFi-Security-Incident | Venus Protocol `2026/2026-03-15_Venus_THE_BorrowBehalf_Donation_Attack.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-15_Venus_THE_BorrowBehalf_Donation_Attack.md) |
| 2026-03-10 | DeFi-Security-Incident | AlkemiEarn `2026/2026-03-10_AlkemiEarn_Self_Liquidation.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-10_AlkemiEarn_Self_Liquidation.md) |
| 2026-03-02 | DeFi-Security-Incident | Inverse Finance FiRM (sDOLA/crvUSD Market) `2026/2026-03-02_InverseFinance_FiRM_sDOLA_YieldSniping_LLAMMA_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-02_InverseFinance_FiRM_sDOLA_YieldSniping_LLAMMA_ETH.md) |
| 2026-02-22 | DeFi-Security-Incident | YieldBlox DAO `2026/2026-02-22_YieldBlox_PriceDependency_Stellar.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-02-22_YieldBlox_PriceDependency_Stellar.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
