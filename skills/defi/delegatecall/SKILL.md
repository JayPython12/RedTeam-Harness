# Delegatecall / proxy storage

**Class:** `delegatecall`  
**2025-2026 corpus:** 8 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Execute code in the caller's storage context or corrupt proxy storage.

## Where it lives

proxies, modules, governance execution, libraries, `delegatecall` to a user/route address.

## Source-review signals

- `delegatecall` to a user-supplied address
- implementation slot writable by a non-admin
- storage layout mismatch on upgrade
- uninitialized implementation
- `selfdestruct` in a library

## Proof plan (Foundry fork)

Fork: point the delegatecall at a malicious implementation, or write the implementation slot, then show the ownership/fund effect.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

target is immutable/allowlisted; the proxy admin is a timelock and the slot is not user-writable.

## Remediation

Immutable/allowlisted targets, EIP-1967 slots, storage gaps/namespaced storage, disable implementation init.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-07 | DeFi-Security-Incident | TrustedVolumes (RFQ market maker / 1inch resolver, *not* 1inch core) `2026/2026-05-07_TrustedVolumes_RFQOrderSignerAccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-07_TrustedVolumes_RFQOrderSignerAccessControl_ETH.md) |
| 2026-04-28 | DeFi-Security-Incident | QNT (reserve pool on Ethereum) `2026/2026-04-28_QNT_AccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-28_QNT_AccessControl_ETH.md) |
| 2026-01-01 | DeFiHackLabs | SynapLogic `src/test/2026-01/SynapLogic_exp.sol` | [source](https://github.com/Zero-Defense-Labs/DeFiHackLabs/blob/e2cc0be819257db7db56a5a424babccdbb99412b/src/test/2026-01/SynapLogic_exp.sol) |
| 2025-12-12 | DeFi-Security-Incident | Ribbon Finance (Aevo) `2025/2025-12-12_RibbonFinance_AccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-12-12_RibbonFinance_AccessControl_ETH.md) |
| 2025-06-25 | DeFi-Security-Incident | Silo Finance `2025/2025-06-25_SiloFinance_ArbitraryCall_Sonic.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-06-25_SiloFinance_ArbitraryCall_Sonic.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
