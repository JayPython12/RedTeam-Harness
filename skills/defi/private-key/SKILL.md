# Compromised key / operational

**Class:** `private-key`  
**2025-2026 corpus:** 5 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Attribute an incident to key compromise rather than a code bug; keep it out of the code-finding queue.

## Where it lives

deployer/owner keys, hot wallets, signer infrastructure.

## Source-review signals

- owner key moved funds directly
- no contract call in the attack tx
- key leaked in source/logs

## Proof plan (Foundry fork)

On-chain: the attacker EOA signs a transfer; no vulnerable contract path.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

a privileged function was abused by a compromised role, not a key.

## Remediation

Multisig/timelock, key rotation, HSMs, least privilege.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-05-23 | DeFi-Security-Incident | StablR (MiCA-licensed EUR/USD stablecoin issuer — USDR, EURR) `2026/2026-05-23_StablR_MultisigKeyCompromiseMint_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-23_StablR_MultisigKeyCompromiseMint_ETH.md) |
| 2026-05-21 | DeFi-Security-Incident | Polymarket (prediction market) `2026/2026-05-21_Polymarket_TopUpWalletKeyCompromise_Polygon.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-05-21_Polymarket_TopUpWalletKeyCompromise_Polygon.md) |
| 2025-04-15 | DeFi-Security-Incident | ZKsync Era (ZK token airdrop distributor contract) `2025/2025-04-15_ZKsync_AirdropAdminKeyCompromise_ZKsync.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-04-15_ZKsync_AirdropAdminKeyCompromise_ZKsync.md) |
| 2025-02-24 | DeFi-Security-Incident | Infini (stablecoin yield protocol, USDC-based) `2025/2025-02-24_Infini_RetainedAdminAccess_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-02-24_Infini_RetainedAdminAccess_ETH.md) |
| 2025-02-21 | DeFi-Security-Incident | Bybit Exchange (Safe{Wallet} multisig) `2025/2025-02-21_Bybit_SafeWalletCompromise_ETH.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-02-21_Bybit_SafeWalletCompromise_ETH.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
