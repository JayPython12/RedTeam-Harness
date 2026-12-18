# Missing or bypassable access control

**Class:** `access-control`  
**2025-2026 corpus:** 34 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Find a privileged state transition reachable by an unprivileged account.

## Where it lives

initialize, setOracle/setFee/setImplementation, mint/burn, upgradeTo, rescue/sweep, pause/unpause.

## Source-review signals

- public/external setter with no modifier
- onlyOwner on the implementation but not the proxy path
- uninitialized proxy/implementation
- role check on `tx.origin` or a caller-supplied address
- unauthenticated off-chain control/fork/threshold API; a capability URL is not authentication
- REST object lookup keyed only by a query parameter (`?user_address=`) or WebSocket channels that omit the REST Bearer check
- live RPC provider key in public JS; test anonymous use and client-spoofed Origin before calling it a finding

## Proof plan (Foundry fork)

Call the setter from a fresh EOA on a fork; show the state change and the downstream value/fund effect.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

role granted to a timelock/multisig by design; two-step ownership; the function is intentionally permissionless.

## Remediation

Explicit role checks on every privileged path; initialize atomically; disable implementation initializers.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-06-09 | DeFi-Security-Incident | Raydium Legacy AMM V3 (deprecated Serum-era pools, dormant since 2021) `2026/2026-06-09_RaydiumV3_LegacyLPMintValidation_SOL.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-06-09_RaydiumV3_LegacyLPMintValidation_SOL.md) |
| 2026-06-07 | DeFi-Security-Incident | Flooring Protocol (formerly Floor Protocol) — NFT fractionalization; "fp" hybrid tokens use the **BT404** standard (a DN404 / ERC-404-style fork mirroring an ERC-20 `fpToken` with its NFT inside one contract) `2026/2026-06-07_FlooringProtocol_BT404GhostOwnershipUnderflow_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-06-07_FlooringProtocol_BT404GhostOwnershipUnderflow_ETH.md) |
| 2026-05-29 | DeFi-Security-Incident | Alephium TokenBridge (Wormhole-style guardian/VAA bridge) `2026/2026-05-29_Alephium_ForgedGuardianVAA_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-29_Alephium_ForgedGuardianVAA_ETH.md) |
| 2026-05-26 | DeFi-Security-Incident | DxSale.network — multi-chain launchpad and liquidity locker (BNB Chain deployment) `2026/2026-05-26_DxSale_LockerBackdoorWithdraw_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-26_DxSale_LockerBackdoorWithdraw_BSC.md) |
| 2026-05-24 | DeFi-Security-Incident | "The SquidRouterModule Contract" — a **third-party** Gnosis Safe module interfacing with Squid Router / Axelar (likely linked to New Market Trading). **NOT** an official Squid product. `2026/2026-05-24_SquidRouterModule_UnverifiedInputConfusedDeputy_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-24_SquidRouterModule_UnverifiedInputConfusedDeputy_ETH.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
