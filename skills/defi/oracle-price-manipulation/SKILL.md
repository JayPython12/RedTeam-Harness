# Oracle / spot-price manipulation

**Class:** `oracle-price-manipulation`  
**2025-2026 corpus:** 33 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Move the price used for mint/borrow/liquidate/redeem inside one transaction and extract value.

## Where it lives

AMM `getReserves`/`slot0`, `balanceOf(pair)`, Chainlink without heartbeat, TWAP with a short window, LP-token pricing.

## Source-review signals

- price from a single DEX pool
- spot `balanceOf` ratio
- no `updatedAt`/`answeredInRound` check
- TWAP period shorter than the manipulation cost
- same-block price read after a swap

## Proof plan (Foundry fork)

Fork test: flash-borrow, swap to move the pool, call the target, unwind, assert profit; or show a stale feed accepted after the heartbeat.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

TWAP long enough / Chainlink with a heartbeat and circuit breaker; price only used for display.

## Remediation

Chainlink + heartbeat + sequencer check, or a long TWAP; cap deviations; do not price LP tokens from spot reserves.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-16 | DeFi-Security-Incident | LendingHookV3 (Uniswap V4 hook-based lending) `2026/2026-05-16_LendingHookV3_SameTxLiquidationPricing_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-16_LendingHookV3_SameTxLiquidationPricing_ETH.md) |
| 2026-03-26 | DeFi-Security-Incident | Unknown Stake `2026/2026-03-26_UnknownStake_BusinessLogic_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-26_UnknownStake_BusinessLogic_BSC.md) |
| 2026-03-22 | DeFi-Security-Incident | Cyrus Finance `2026/2026-03-22_CyrusFinance_BusinessLogic_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-22_CyrusFinance_BusinessLogic_BSC.md) |
| 2026-03-02 | DeFi-Security-Incident | Inverse Finance FiRM (sDOLA/crvUSD Market) `2026/2026-03-02_InverseFinance_FiRM_sDOLA_YieldSniping_LLAMMA_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-02_InverseFinance_FiRM_sDOLA_YieldSniping_LLAMMA_ETH.md) |
| 2026-02-26 | DeFi-Security-Incident | Ploutos Market (Ethereum Ploutos Market) `2026/2026-02-26_PloutosMarket_WrongOracle_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-02-26_PloutosMarket_WrongOracle_ETH.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
