# Arbitrary call / calldata crafting

**Class:** `arbitrary-call`  
**2025-2026 corpus:** 17 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Make the contract call an attacker-chosen target/selector with attacker-chosen data.

## Where it lives

multicall, routers, zaps, permit+call, `address.call(data)`, `delegatecall`, bridge message execution.

## Source-review signals

- user-supplied `target`/`data` in `.call`/`.delegatecall`
- unchecked interaction length
- multicall that forwards `msg.value` per call
- permit followed by an arbitrary call

## Proof plan (Foundry fork)

Fork: pass a malicious target/selector, show the target state change (e.g. approve/transfer) and the fund movement.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

target allowlisted, selector allowlisted, `msg.sender` is the target, or the call is a staticcall.

## Remediation

Allowlist targets/selectors, verify `msg.sender`, never forward raw calldata from users.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-24 | DeFi-Security-Incident | "The SquidRouterModule Contract" — a **third-party** Gnosis Safe module interfacing with Squid Router / Axelar (likely linked to New Market Trading). **NOT** an official Squid product. `2026/2026-05-24_SquidRouterModule_UnverifiedInputConfusedDeputy_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-24_SquidRouterModule_UnverifiedInputConfusedDeputy_ETH.md) |
| 2026-04-28 | DeFi-Security-Incident | QNT (reserve pool on Ethereum) `2026/2026-04-28_QNT_AccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-28_QNT_AccessControl_ETH.md) |
| 2026-04-28 | DeFi-Security-Incident | JetonRouter `2026/2026-04-28_JetonRouter_BusinessLogic_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-28_JetonRouter_BusinessLogic_ETH.md) |
| 2026-01-30 | DeFi-Security-Incident | Gyro.finance (Arbitrum Liquidity Management Protocol) `2026/2026-01-30_Gyro_ArbitraryCall_ARB.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-01-30_Gyro_ArbitraryCall_ARB.md) |
| 2026-01-25 | DeFi-Security-Incident | SwapNet (DEX Aggregator) `2026/2026-01-25_SwapNet_ArbitraryCall_ARB.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-01-25_SwapNet_ArbitraryCall_ARB.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
