# Denial of service / lock

**Class:** `dos`  
**2025-2026 corpus:** 19 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Make a fund-moving or time-sensitive path revert for everyone, or lock a user's funds.

## Where it lives

loops over unbounded arrays, push-to-array, external call to a reverting receiver, rounding to zero, paused state.

## Source-review signals

- unbounded loop over user-controlled array
- `transfer` to a contract that reverts
- division by zero / underflow on a boundary
- a single bad actor blocks a shared queue

## Proof plan (Foundry fork)

Fork: add the blocking element; assert the fund-moving call reverts for a normal user.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the array is bounded by an admin cap; pull-payment pattern; the revert is intentional.

## Remediation

Pull payments, bounded arrays, try/catch, per-user isolation.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-06-09 | DeFi-Security-Incident | TOP / "Token of Power" governance — an **Aragon DAO** on Ethereum. Total supply only **16,384 TOP** (trivial supply / value). `2026/2026-06-09_TOPToken_GovernanceMintTakeover_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-06-09_TOPToken_GovernanceMintTakeover_ETH.md) |
| 2026-05-26 | DeFi-Security-Incident | DxSale.network — multi-chain launchpad and liquidity locker (BNB Chain deployment) `2026/2026-05-26_DxSale_LockerBackdoorWithdraw_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-26_DxSale_LockerBackdoorWithdraw_BSC.md) |
| 2026-01-01 | DeFiHackLabs | makina `src/test/2026-01/makina_exp.sol` | [source](https://github.com/Zero-Defense-Labs/DeFiHackLabs/blob/e2cc0be819257db7db56a5a424babccdbb99412b/src/test/2026-01/makina_exp.sol) |
| 2025-11-01 | DeFiHackLabs | BalancerV2 `src/test/2025-11/BalancerV2_exp.sol` | [source](https://github.com/Zero-Defense-Labs/DeFiHackLabs/blob/e2cc0be819257db7db56a5a424babccdbb99412b/src/test/2025-11/BalancerV2_exp.sol) |
| 2025-11-01 | DeFiHackLabs | Moonwell `src/test/2025-11/Moonwell_exp.sol` | [source](https://github.com/Zero-Defense-Labs/DeFiHackLabs/blob/e2cc0be819257db7db56a5a424babccdbb99412b/src/test/2025-11/Moonwell_exp.sol) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
