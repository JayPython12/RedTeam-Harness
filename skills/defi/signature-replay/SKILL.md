# Signature, permit and replay

**Class:** `signature-replay`  
**2025-2026 corpus:** 5 incident(s)  
**Status:** distilled from public incident metadata; no upstream code is vendored.

## Objective

Reuse a signature or bypass the signer/nonce/deadline check.

## Where it lives

EIP-2612 permit, EIP-712 intents, meta-transactions, `ecrecover`, multicall, cross-chain messages.

## Source-review signals

- `ecrecover` without the `\x19Ethereum Signed Message` prefix or low-s check
- nonce not consumed / not in the digest
- `chainId`/verifying contract missing from the domain
- permit with no deadline or a shared nonce
- signature accepted after a nonce reset
- off-chain API accepts a client-supplied digest (e.g. `txDataHash`) separate from the signed payload and stores attacker-chosen data; recompute the EIP-712 hash and bind signer/nonce/chain/contract
- same signed request body accepted twice or pending signatures readable without auth

## Proof plan (Foundry fork)

Fork: replay the same signature twice, or replay across a fork/chain, or use a malleated signature; assert a second state change.

## On-chain signals to check first

- Proxy/admin/implementation slots; owner and pending-owner.
- Oracle source, heartbeat, decimals and fallback.
- Token transfer semantics (fee-on-transfer, rebasing, return value).
- Pause/liquidation/keeper roles and the timelock.

## False positives

OZ EIP712 + nonces + deadline; the nonce is consumed before the external call.

## Remediation

EIP-712 domain with chainId + verifying contract, per-signer nonce, deadline, low-s, and consume before effects.

## Corpus references (metadata only)

| Date | Source | Protocol / path | Link |
|---|---|---|---|
| 2026-03-10 | DeFi-Security-Incident | AlkemiEarn `2026/2026-03-10_AlkemiEarn_Self_Liquidation.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-03-10_AlkemiEarn_Self_Liquidation.md) |
| 2026-02-27 | DeFi-Security-Incident | Squid Protocol* (based on BSCScan community tag, unconfirmed) `2026/2026-02-27_SquidProtocol_SignatureReplay_BSC.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2026/2026-02-27_SquidProtocol_SignatureReplay_BSC.md) |
| 2025-05-26 | DeFi-Security-Incident | Dexodus Finance (Perpetual Derivatives DEX) `2025/2025-05-26_DexodusFinance_PriceDependency_Base.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-05-26_DexodusFinance_PriceDependency_Base.md) |
| 2025-04-14 | DeFi-Security-Incident | KiloEx (Perpetual Trading DEX) `2025/2025-04-14_KiloEx_AccessControl_Base.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-04-14_KiloEx_AccessControl_Base.md) |
| 2025-01-27 | DeFi-Security-Incident | ODOS Limit Order Router `2025/2025-01-27_ODOS_ERC6492SignatureBypass.md` | [source](https://github.com/kismp123/DeFi-Security-Incident/blob/65d12c54ccf291cf1ec54ab2f8d8c5e1820ae9d2/2025/2025-01-27_ODOS_ERC6492SignatureBypass.md) |

> The table is provenance only. Read the linked write-up/PoC upstream; do not paste it into this repository (licence varies).
