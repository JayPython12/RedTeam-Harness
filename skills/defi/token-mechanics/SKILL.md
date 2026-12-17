# Fee-on-transfer / rebasing / approval

**Class:** `token-mechanics`  
**2025-2026 corpus:** 14 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Exploit a token that does not transfer exactly the requested amount, or an allowance that is not what it seems.

## Where it lives

deposit/withdraw accounting, `transferFrom` amount, rebasing balances, infinite approvals.

## Source-review signals

- accounting uses `amount` instead of the balance delta
- `approve` from user input
- `transferFrom` return ignored
- rebasing token in a share vault

## Proof plan (Foundry fork)

Fork with a fee-on-transfer/rebasing mock; assert the vault books more than it received or the user withdraws more than deposited.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the token is standard and allowlisted; the code measures the delta.

## Remediation

Measure balance deltas, use `safeTransfer` + return check, avoid rebasing in share accounting.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-07 | DeFi-Security-Incident | TrustedVolumes (RFQ market maker / 1inch resolver, *not* 1inch core) `2026/2026-05-07_TrustedVolumes_RFQOrderSignerAccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-07_TrustedVolumes_RFQOrderSignerAccessControl_ETH.md) |
| 2026-04-28 | DeFi-Security-Incident | Ycdeal3 `2026/2026-04-28_Ycdeal3_AccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-28_Ycdeal3_AccessControl_ETH.md) |
| 2026-04-26 | DeFi-Security-Incident | ZetaChain `2026/2026-04-26_ZetaChain_AccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-26_ZetaChain_AccessControl_ETH.md) |
| 2026-04-07 | DeFi-Security-Incident | HERMES (HB Token) `2026/2026-04-07_HERMES_HB_PoolTaxDrain_AMM_k_Zero.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-07_HERMES_HB_PoolTaxDrain_AMM_k_Zero.md) |
| 2025-12-02 | DeFi-Security-Incident | Goldfinch Finance (RWA Lending Protocol) `2025/2025-12-02_Goldfinch_Exploit_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-12-02_Goldfinch_Exploit_ETH.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
