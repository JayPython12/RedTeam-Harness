# Off-chain auth, digest binding and key exposure

**Source:** field lessons distilled from authorized Web3 frontend/API reviews
(2026), generalized for future engagements. No vendor code, live endpoints or
credentials are stored here.

**Harness support:** `modules/offchain_authz.py` (`--offchain config.json`;
passive JS RPC-key scan works without a config) and the `offchain` module in
`playbooks/defi-web3.yaml` / `playbooks/web-api.yaml`.

## When to open this

Any Web3 app with an API in front of smart accounts, relayers, fork/simulation
controls, perps/order APIs, or public JS bundles. Contract review alone misses
these: the bug is in how the backend authenticates, hashes, stores or exposes
the request.

## 1. Client-supplied digest / signature replay

**Rule:** the server must recompute the EIP-712 / typed-data hash from the
exact payload it is about to store or execute, and bind signer, nonce, chainId,
verifying contract, action and deadline. Never treat a client-supplied digest
field as the thing the signature covers.

Checklist:

- Find endpoints accepting `{payload/data/txData, digest/txDataHash, signature,
  nonce, owner/signer}`. Note whether digest is recomputed server-side or
  echoed alongside payload.
- Replay the exact signed body twice: is the nonce/digest consumed before
  effects, and is the second request rejected?
- Change the payload while keeping the client digest and signature unchanged;
  if accepted and stored, the signature is not bound to the payload.
- Check `GET` pending/activity endpoints for signatures or pre-signatures
  readable without auth.
- Do not trust client-side JS checks (`txDataHash mismatch` in the UI is not a
  server control). Confirm persistence via a read-back endpoint and classify
  against actual fund/authorization impact.
- Proof: show baseline accepted, mutated payload accepted under unchanged
  signature/digest, and persisted state or an execution path that uses the
  attacker payload. Do not overclaim execution if the executor rejects it.

False positives: server recomputes the hash from canonical fields; nonce and
deadline are enforced; endpoint is read-only simulation that cannot persist.

## 2. Unauthenticated control / fork / threshold APIs

**Rule:** capability URLs and obscure paths are not authentication. Any
state-changing control API (fork creation, threshold override, simulation,
admin/keeper settings) needs caller auth and object ownership checks.

Checklist:

- Enumerate API paths from public JS and OpenAPI; flag fork/vnet/threshold/
  simulation/control endpoints even if hidden from navigation.
- First send anonymous reads/requests; then only with `confirm` and
  `allow_state_change` in `--offchain` config, test whether the anonymous call
  is accepted.
- A threshold-0 multisig accepts execution with empty signatures. If an
  unauthenticated API can set the threshold, prove the 0-threshold execution
  transaction/receipt before claiming a drain; if a timeout prevented receipt
  capture, report the confirmed threshold override separately and leave the
  drain unconfirmed.
- Treat caller-supplied RPC/vnet URLs as input validation and SSRF surface too;
  keep tests against authorized infrastructure.
- Capability URL lesson: a URL containing an unguessable id or hosted vnet id
  is still authorization-equivalent only if the server binds it to the caller;
  test under a separate identity/anonymous session.

## 3. Public JS bundle RPC key exposure + Origin gate

**Rule:** a provider key in a browser bundle is not automatically a critical
credential leak, but validate whether it is actually billable/usable and
whether the provider's Origin allowlist can be bypassed by a client-supplied
`Origin` header.

Checklist:

- Crawl the HTML, all same-origin `*.js` bundles and lazy chunks (not only the
  main bundle). Extract provider URLs for Alchemy, Infura, Tenderly, QuickNode,
  Ankr and similar gateways.
- Never store or print raw keys: hash/mask them and redact URLs in reports.
- Validate with a single read-only JSON-RPC call (`eth_chainId`) only if
  validation is authorized and the provider host is in scope. Do not call admin
  methods, do not move funds, keep rate low.
- Test in order: anonymous/no `Origin`, then a spoofed `Origin` matching the
  dApp origin. If anonymous works, it is quota/fee abuse by anyone. If only
  spoofed `Origin` works, the allowlist is bypassable from non-browser clients.
- If the provider rejects both, report only the key exposure as a candidate or
  informational finding according to program rules; state clearly that no
  provider admin access or credential takeover was tested.
- Check whether separate bundles use separate keys with different restrictions
  and document each key's observed behavior.

## 4. REST / WebSocket auth parity and object-parameter BOLA

**Rule:** WebSocket handshake auth must match the REST auth of the same
resource. An address or object id in a query parameter is object selection,
not authentication.

Checklist:

- List REST endpoints for a user/object resource and compare authenticated
  owner response vs anonymous response with the object query param
  (`?user_address=`, `?account=`, `?owner=`).
- Empty-list responses are not proof: verify with an account that has records
  and compare to the authenticated baseline.
- Enumerate WebSocket channel URLs (`/strategies/ws`, `/orders/ws`, ...) and
  attempt an anonymous handshake; read one frame with a short timeout to see
  whether live data is pushed before any auth message.
- Test parity: if REST requires `Authorization: Bearer` and WS accepts an
  anonymous handshake or empty-credential upgrade, report the gap. Confirm
  whether writes require JWT separately; do not claim write impact from a
  read-only socket.
- Proof: show REST/list or WS frame from an anonymous/other-identity session
  containing the owner's non-empty records, with no mutation.

## Evidence and safety

- Use only authorized targets and low request rates; no DoS, no state-changing
  tests without explicit opt-in flags, no real funds.
- Attach request/response excerpts with tokens/keys/signatures redacted.
- Keep severity honest: threshold override without drain, unauth key exposure
  without provider admin takeover, and empty-list WS exposure are different
  claims; state exactly what was observed.

## Harness module config

`modules/offchain_authz.py` implements config-driven checks for all four
classes:

```json
{
  "confirm": true,
  "allow_state_change": true,
  "signed_binding": {
    "endpoint": "/api/signed-action", "method": "POST",
    "baseline_body": {"payload": {"to": "0x..."}, "digest": "0x...", "signature": "0x..."},
    "digest_field": "digest", "payload_field": "payload",
    "payload_mutations": [{"to": "0x0000000000000000000000000000000000000000"}],
    "replay": true,
    "verify_path": "/api/actions"
  },
  "control_endpoints": [
    {"method": "POST", "path": "/api/control", "body": {"value": 0},
     "success_status": [200, 201], "verify_path": "/api/control/state",
     "verify_regex": "\"value\"\\s*:\\s*0"}
  ],
  "rpc_exposure": {"scan": true, "validate": true,
                   "spoof_origin": "https://app.example"},
  "surface_parity": {
    "owner_headers": {"Authorization": "Bearer ..."},
    "rest": [{"path": "/v1/records", "param": "user_address", "value": "0x..."}],
    "ws": ["wss://api.example/v1/records/ws"],
    "rest_requires_auth": true
  }
}
```
