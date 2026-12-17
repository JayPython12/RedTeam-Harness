# Governance and timelock

**Class:** `governance`  
**2025-2026 corpus:** 6 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Pass or execute a proposal that transfers value or changes a critical parameter outside the intended process.

## Where it lives

governor, timelock, multisig, voting escrow, delegatecall execution.

## Source-review signals

- proposal executes arbitrary calldata
- quorum snapshot manipulable
- timelock bypass
- flash-loaned voting power

## Proof plan (Foundry fork)

Fork: build the proposal, vote, execute; assert the treasury/parameter change.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

the timelock/multisig is trusted and the proposal is authorised.

## Remediation

Timelock, quorum snapshot, execution allowlist, veto.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-06-09 | DeFi-Security-Incident | TOP / "Token of Power" governance — an **Aragon DAO** on Ethereum. Total supply only **16,384 TOP** (trivial supply / value). `2026/2026-06-09_TOPToken_GovernanceMintTakeover_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-06-09_TOPToken_GovernanceMintTakeover_ETH.md) |
| 2026-04-28 | DeFi-Security-Incident | JUDAO Token `2026/2026-04-28_JUDAOToken_BusinessLogic_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-04-28_JUDAOToken_BusinessLogic_BSC.md) |
| 2025-03-15 | DeFi-Security-Incident | wKeyDAO `2025/2025-03-15_wKeyDAO_NFTReentrancy.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-03-15_wKeyDAO_NFTReentrancy.md) |
| 2025-03-01 | DeFiHackLabs | wKeyDAO `src/test/2025-03/wKeyDAO_exp.sol` | [source](https://github.com/Zero-Defense-Labs/DeFiHackLabs/blob/e2cc0be819257db7db56a5a424babccdbb99412b/src/test/2025-03/wKeyDAO_exp.sol) |
| 2025-03-01 | learn-evm-attacks | MobiusDAO `test/Business_Logic/MobiusDAO` | [source](https://github.com/BenBktech/learn-evm-attacks/blob/54c1ec34b03d92dd728571e8f7b4496ca4dd2665/README.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
