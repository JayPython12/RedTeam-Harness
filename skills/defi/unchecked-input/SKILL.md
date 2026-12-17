# Unchecked input / validation gap

**Class:** `unchecked-input`  
**2025-2026 corpus:** 19 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Feed a value the code assumes is bounded, canonical or non-zero.

## Where it lives

amounts, addresses, arrays, lengths, signatures, routes, token decimals.

## Source-review signals

- no zero-address/zero-amount check
- array lengths not matched
- `abi.decode` of untrusted data without a length check
- token decimals assumed 18
- calldata length not verified

## Proof plan (Foundry fork)

Fork: pass the malformed input; show the state corruption or fund loss.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the caller is trusted and the value is validated upstream.

## Remediation

Validate zero/length/range/decimals; use typed structs and checked decode.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-06-14 | DeFi-Security-Incident | Aztec Connect (deprecated zk-rollup / DeFi-bridge product, sunset March 2023; contracts immutable) `2026/2026-06-14_AztecConnect_ProofSettlementCountMismatch_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-06-14_AztecConnect_ProofSettlementCountMismatch_ETH.md) |
| 2026-06-07 | DeFi-Security-Incident | Flooring Protocol (formerly Floor Protocol) — NFT fractionalization; "fp" hybrid tokens use the **BT404** standard (a DN404 / ERC-404-style fork mirroring an ERC-20 `fpToken` with its NFT inside one contract) `2026/2026-06-07_FlooringProtocol_BT404GhostOwnershipUnderflow_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-06-07_FlooringProtocol_BT404GhostOwnershipUnderflow_ETH.md) |
| 2026-05-24 | DeFi-Security-Incident | "The SquidRouterModule Contract" — a **third-party** Gnosis Safe module interfacing with Squid Router / Axelar (likely linked to New Market Trading). **NOT** an official Squid product. `2026/2026-05-24_SquidRouterModule_UnverifiedInputConfusedDeputy_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-24_SquidRouterModule_UnverifiedInputConfusedDeputy_ETH.md) |
| 2026-04-28 | DeFi-Security-Incident | Ycdeal3 `2026/2026-04-28_Ycdeal3_AccessControl_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-28_Ycdeal3_AccessControl_ETH.md) |
| 2026-04-13 | DeFi-Security-Incident | Dango (DeFi Protocol — perps + AMM on T.E.A.M Blockchain) `2026/2026-04-13_Dango_BridgeCrossChain_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-13_Dango_BridgeCrossChain_ETH.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
