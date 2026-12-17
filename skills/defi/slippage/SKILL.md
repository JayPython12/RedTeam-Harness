# Slippage / min-out

**Class:** `slippage`  
**2025-2026 corpus:** 6 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Execute at a price the user did not consent to.

## Where it lives

swap, mint, redeem, deposit, withdraw, zap.

## Source-review signals

- `minAmountOut == 0`
- min-out computed from a manipulable quote
- deadline missing
- fee applied after the min-out check

## Proof plan (Foundry fork)

Fork: move the price before the victim tx; assert the victim receives less than the bound.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the bound is set off-chain and enforced on-chain; private order flow.

## Remediation

Enforce a user-supplied min-out and deadline on-chain.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2025-11-10 | DeFi-Security-Incident | DRLVaultV3 `2025/2025-11-10_DRLVaultV3_SlippageAmm_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-11-10_DRLVaultV3_SlippageAmm_ETH.md) |
| 2025-05-27 | DeFi-Security-Incident | Usual Money (USD0++) `2025/2025-05-27_UsualMoney_VaultPriceArbitrage.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-05-27_UsualMoney_VaultPriceArbitrage.md) |
| 2025-03-25 | DeFi-Security-Incident | Abracadabra Money (MIM / Spell) `2025/2025-03-25_MIMSpell_CauldronRounding_ARB.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-03-25_MIMSpell_CauldronRounding_ARB.md) |
| 2025-03-01 | DeFi-Security-Incident | Zoth (ZeUSD — RWA Restaking Stablecoin) `2025/2025-03-01_ZeUSD_SlippageProtection_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-03-01_ZeUSD_SlippageProtection_ETH.md) |
| 2025-02-07 | DeFi-Security-Incident | ADACash (Cashverse) `2025/2025-02-07_ADACash_SlippageProtection_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-02-07_ADACash_SlippageProtection_BSC.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
