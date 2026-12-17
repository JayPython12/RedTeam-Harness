# Bridge / cross-chain message

**Class:** `bridge`  
**2025-2026 corpus:** 7 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Forge or replay a cross-chain message, or bypass the source-chain/peer check.

## Where it lives

LayerZero/Wormhole/Axelar adapters, message receivers, `lzReceive`, `execute`, nonce/peer checks.

## Source-review signals

- missing `peer`/`srcChainId` check
- message replay (no nonce)
- arbitrary `_to`/payload execution
- unchecked gas/refund

## Proof plan (Foundry fork)

Fork/mock endpoint: deliver a crafted message; assert mint/unlock/execute.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the endpoint is trusted and the peer is pinned; the message id is consumed.

## Remediation

Pin peer/chain, consume message ids, verify payload, rate-limit.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-30 | DeFi-Security-Incident | Gravity Bridge (Cosmos ↔ Ethereum asset bridge) `2026/2026-05-30_GravityBridge_ValidatorSigningKeyCompromise_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-30_GravityBridge_ValidatorSigningKeyCompromise_ETH.md) |
| 2026-05-18 | DeFi-Security-Incident | Verus Ethereum Bridge `2026/2026-05-18_VerusBridge_SourceAmountValidationBypass_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-18_VerusBridge_SourceAmountValidationBypass_ETH.md) |
| 2026-04-26 | DeFi-Security-Incident | ZetaChain `2026/2026-04-26_ZetaChain_AccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-26_ZetaChain_AccessControl_ETH.md) |
| 2026-04-13 | DeFi-Security-Incident | Hyperbridge (ISMP / TokenGateway on Ethereum) `2026/2026-04-13_Hyperbridge_TokenGateway_ForgedProof_FakeMint_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-13_Hyperbridge_TokenGateway_ForgedProof_FakeMint_ETH.md) |
| 2026-04-13 | DeFi-Security-Incident | Dango (DeFi Protocol — perps + AMM on T.E.A.M Blockchain) `2026/2026-04-13_Dango_BridgeCrossChain_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-13_Dango_BridgeCrossChain_ETH.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
