# Rounding, decimals and unit mismatches

**Class:** `rounding-precision`  
**2025-2026 corpus:** 14 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Find a directional rounding or decimal error that compounds into a withdrawable surplus.

## Where it lives

share/asset conversions, fee math, interest index, liquidation bonus, price decimals (8 vs 18 vs token decimals).

## Source-review signals

- `/` before `*`
- `mulDiv` without an explicit rounding direction
- mixing 1e8/1e18/token decimals
- `unchecked` around balance math
- fee ceil/floor inconsistent with the protocol's favour

## Proof plan (Foundry fork)

Fork: repeat the operation N times or use a tiny/huge amount; assert the attacker's balance grows while the protocol's does not.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

rounding always in the protocol's favour; bounds make the drift negligible.

## Remediation

Explicit rounding direction, high-precision `mulDiv`, unit tests across decimals, fuzz the boundary.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-06-07 | DeFi-Security-Incident | Flooring Protocol (formerly Floor Protocol) — NFT fractionalization; "fp" hybrid tokens use the **BT404** standard (a DN404 / ERC-404-style fork mirroring an ERC-20 `fpToken` with its NFT inside one contract) `2026/2026-06-07_FlooringProtocol_BT404GhostOwnershipUnderflow_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-06-07_FlooringProtocol_BT404GhostOwnershipUnderflow_ETH.md) |
| 2026-04-29 | DeFi-Security-Incident | Aftermath Finance (Perpetuals module, Sui) `2026/2026-04-29_AftermathFinance_BusinessLogic_Sui.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-29_AftermathFinance_BusinessLogic_Sui.md) |
| 2026-03-17 | DeFi-Security-Incident | dTRINITY (dLEND) `2026/2026-03-17_dTRINITY_PrecisionLoss_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-17_dTRINITY_PrecisionLoss_ETH.md) |
| 2026-01-10 | DeFi-Security-Incident | FutureSwap `2026/2026-01-10_FutureSwap_UnitMismatch.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-01-10_FutureSwap_UnitMismatch.md) |
| 2026-01-08 | DeFi-Security-Incident | Truebit `2026/2026-01-08_Truebit_BondingCurveOverflow.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-01-08_Truebit_BondingCurveOverflow.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
