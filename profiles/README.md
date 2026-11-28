# Protocol profiles

One JSON file per protocol, consumed by `modules/agent_binding.py`.

Resolution order for `signer.profile`:

1. an existing file path (absolute or relative),
2. `profiles/<name>.json`,
3. a built-in (`ticko`, `typed_data`),
4. fallback to `ticko`.

## Schema

Two shapes, selected by `kind`.

### `kind: "ticko"` (tag + actionHash scheme)

```json
{
  "kind": "ticko",
  "domain":  { "name": "…", "version": "…", "verifyingContract": "0x…" },
  "chain_ids": { "mainnet": 1, "testnet": 2 },
  "action_tags": { "PlaceOrder": 7 }
}
```

The action supplies `action_tag` + `action_params`; the module computes
`keccak256(bytes([tag]) || utf8(compact_json(sorted_keys(params))))`, builds the
`Agent` typed data, and signs.

### `kind: "typed_data"` (generic EIP-712)

```json
{
  "kind": "typed_data",
  "typed_data": {
    "domain": { "…": "…" },
    "types": { "Order": [ { "name": "…", "type": "…" } ] },
    "primaryType": "Order",
    "message": { "…": "{{signer_address}}" }
  },
  "body_template": {
    "signer_address": "{{signer_address}}",
    "target_address": "{{target_address}}",
    "nonce": "{{nonce}}",
    "expires_after": "{{expires_after}}",
    "signature": "{{signature}}"
  }
}
```

An action may override either block. Placeholders:
`{{signer_address}} {{nonce}} {{expires_after}} {{target_address}}
{{signature}} {{signature.r}} {{signature.s}} {{signature.v}}`.

### `kind: "hyperliquid"` (msgpack action hash + phantom Agent)

```json
{
  "kind": "hyperliquid",
  "domain": { "name": "Exchange", "version": "1", "chainId": 1337,
              "verifyingContract": "0x…" },
  "mainnet_source": "a",
  "testnet_source": "b"
}
```

The action supplies `action` (the Hyperliquid action object), optional
`vault_address` and `expires_after`. The module computes
`keccak256(msgpack(action) || nonce(8B) || vault || expires)`, wraps it as
`{source, connectionId}`, and signs the `Agent` struct with the `Exchange`
domain. Body: `{action, nonce, signature, vaultAddress, expiresAfter?}`.

## Capture procedure

Do not invent values. A wrong domain/type yields a signature the server rejects,
which is indistinguishable from "authorization enforced" — a false clean.

1. Fetch the target's JS bundles (static origin).
2. Find `signTypedData` / `eth_signTypedData_v4` call sites; note `primaryType`.
3. Extract the `domain` object and the `types` array verbatim.
4. Follow the request builder: which action fields merge into the body, and
   where `signature {r,s,v}`, `nonce`, and expiry land.
5. If the protocol hashes an action (tag + serialized params), recover the
   serializer and the tag map; reproduce it byte-for-byte.
6. Sign locally with a throwaway key and `ecrecover` it — the recovered address
   must equal the signer before the profile is trusted.
7. Only then add the file here.

## Status

| Protocol | kind | Status |
|---|---|---|
| Ticko | ticko | verified from bundle, 2026-11-28 |
| Hyperliquid | hyperliquid | domain from bundle; hash + phantom Agent verified vs official SDK |
| others | — | capture required per target |

Notes on shape, not values:

- dYdX v4 is a Cosmos appchain; its order signing is not EIP-712 — a different
  signing module is needed.
- GMX executes orders on-chain; there is no off-chain typed-data order to sign.
- Hyperliquid is implemented as `kind: hyperliquid` (msgpack action hash ->
  phantom `Agent`), not a static typed-data profile.
- Vertex, Aevo and similar off-chain order books use EIP-712; capture their
  exact domain/types before use.

## Safety

Profiles are inert data. The module still refuses any request unless
`allow_state_change` is true, every `target_address` is in `owned_addresses`,
and the endpoint is in scan scope. A profile never authorizes a target.
