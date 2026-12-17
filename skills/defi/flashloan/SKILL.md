# Flash-loan-enabled logic

**Class:** `flashloan`  
**2025-2026 corpus:** 26 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Show that atomic, uncollateralised capital turns a small logic/price gap into a profit.

## Where it lives

borrow/collateral accounting, share pricing, reward snapshots, fee-on-transfer assumptions, callback entrypoints.

## Source-review signals

- balance/share ratio read in the same tx
- reward or fee snapshot without a time weight
- callback that trusts the caller
- no minimum holding period

## Proof plan (Foundry fork)

Foundry fork with a flash-loan provider (Aave/Balancer/Dodo); one tx, assert profit after repayment.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the path is time-locked or requires a prior epoch; the flash loan fee exceeds the gap.

## Remediation

TWAP/oracle, time-weighted balances, commit-reveal or epoch snapshots, callback auth.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-05 | DeFi-Security-Incident | Ekubo Protocol (EVM Router/Extension) `2026/2026-05-05_Ekubo_IPayerCallbackPayerSpoofing_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-05_Ekubo_IPayerCallbackPayerSpoofing_ETH.md) |
| 2026-03-17 | DeFi-Security-Incident | dTRINITY (dLEND) `2026/2026-03-17_dTRINITY_PrecisionLoss_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-17_dTRINITY_PrecisionLoss_ETH.md) |
| 2026-02-14 | DeFi-Security-Incident | SOF Token (Space Original Finance) `2026/2026-02-14_SOFToken_BusinessLogic_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-02-14_SOFToken_BusinessLogic_BSC.md) |
| 2026-02-13 | DeFi-Security-Incident | OCA (BSC) `2026/2026-02-13_OCA_BusinessLogic_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-02-13_OCA_BusinessLogic_BSC.md) |
| 2025-08-25 | DeFi-Security-Incident | Hexotic `2025/2025-08-25_Hexotic_FlashSwap-TakeFunction.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-08-25_Hexotic_FlashSwap-TakeFunction.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
