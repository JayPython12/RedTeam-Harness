# Reentrancy and read-only reentrancy

**Class:** `reentrancy`  
**2025-2026 corpus:** 5 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Prove that an external call lets an attacker re-enter before state is finalised, or read a half-updated pool/oracle.

## Where it lives

withdraw/claim/swap/liquidate, ERC777/ERC667/ERC1155 hooks, flash-loan callbacks, view functions used as oracles.

## Source-review signals

- state write after `.call`/`transferFrom`/`safeTransfer`
- missing nonReentrant on a fund-moving path
- pool `getReserves`/`totalSupply` read during a callback
- callback that does not verify `initiator`

## Proof plan (Foundry fork)

Foundry fork; attacker contract re-enters the target; assert the invariant before/after and the attacker's net profit in the fork.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

checks-effects-interactions already followed; reentrancy guard present; callback restricted to a trusted router.

## Remediation

CEI + nonReentrant; verify callback initiator; use a stored/oracle price instead of live balances.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2025-07-09 | DeFi-Security-Incident | GMX V1 `2025/2025-07-09_GMX_UnverifiedInput_ARB.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-07-09_GMX_UnverifiedInput_ARB.md) |
| 2025-04-08 | DeFi-Security-Incident | Laundromat `2025/2025-04-08_Laundromat_WithdrawReentrancy.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-04-08_Laundromat_WithdrawReentrancy.md) |
| 2025-03-15 | DeFi-Security-Incident | wKeyDAO `2025/2025-03-15_wKeyDAO_NFTReentrancy.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-03-15_wKeyDAO_NFTReentrancy.md) |
| 2025-03-05 | DeFi-Security-Incident | Pump (TAGAIFUN, GROK, PEPE, TEST tokens) `2025/2025-03-05_PumpToken_BuyTokenReentrancy.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-03-05_PumpToken_BuyTokenReentrancy.md) |
| 2025-02-22 | DeFi-Security-Incident | StepHero NFTs `2025/2025-02-22_StepHeroNFTs_ClaimReferralReentrancy.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-02-22_StepHeroNFTs_ClaimReferralReentrancy.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
