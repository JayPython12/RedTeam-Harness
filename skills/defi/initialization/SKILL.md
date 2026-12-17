# Initialization / first-caller

**Class:** `initialization`  
**2025-2026 corpus:** 1 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Become the owner/initializer of a proxy or implementation before the legitimate deployer.

## Where it lives

UUPS/Transparent proxies, `initialize`, `init`, `setUp`, implementation contracts.

## Source-review signals

- `initialize` without `initializer`/`onlyOwner`
- implementation not `_disableInitializers()`
- initialize callable on the implementation
- no atomic deploy+init

## Proof plan (Foundry fork)

Fork: call `initialize` from an attacker EOA; show ownership/parameter change.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the proxy is already initialized; the implementation constructor disables initializers.

## Remediation

`initializer` + `_disableInitializers()` in the constructor; atomic deploy/init; timelock.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2025-02-12 | DeFi-Security-Incident | Unverified Contract (d4f1) `2025/2025-02-12_Unverified_d4f1_UninitializedProxy.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-02-12_Unverified_d4f1_UninitializedProxy.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
