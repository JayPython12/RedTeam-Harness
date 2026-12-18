# DeFi off-chain auth field lessons (2026)

Generalized lessons from authorized Web3 frontend/API reviews where the smart
contracts were not the weak point. They are captured as a reusable skill
(`skills/defi/offchain-auth/SKILL.md`) and a harness module
(`modules/offchain_authz.py`, CLI `--offchain`). No vendor code, live keys or
target credentials are stored in this repository.

## What was missed and where it is now checked

| Missed class | Failure mode | Harness coverage |
|---|---|---|
| Client-supplied digest / signature replay | Server trusts client `txDataHash` as the signed digest while storing a different payload; same signed body accepted twice; pending signatures exposed | `offchain_authz` `signed_binding`; `agent_binding` replay; `signature-replay` skill signals |
| Unauthenticated control/fork threshold APIs | Hidden API changes multisig/fork thresholds without auth; capability URL mistaken for authentication; threshold 0 enables empty-signature execution | `offchain_authz` `control_endpoints` (requires `confirm` + `allow_state_change`); `authz`, `flow_engine`, `access-control` skill signals |
| Public bundle RPC key exposure + Origin bypass | Live Alchemy/Infura/Tenderly keys in JS chunks; provider allowlists bypassed with client-supplied `Origin`; billable RPC quota abuse | `offchain_authz` `rpc_exposure` (passive scan + opt-in read-only `eth_chainId` anonymous/spoofed-Origin check, masked keys); `creds` secrets scan |
| REST/WS auth parity and object-parameter BOLA | REST lookups keyed only by `?user_address=`; WebSocket channels accept anonymous upgrades while REST requires Bearer; live pushes to unauth sockets | `offchain_authz` `surface_parity` (owner-vs-anonymous REST comparison + anonymous WS channel handshake); `websocket`, `authz`, `defi-web3` playbook |

## Classification discipline

- A key exposed in a bundle is a **credential-exposure candidate** until a
  read-only provider probe shows anonymous or spoofed-Origin use; that proves
  quota/fee abuse, not provider admin takeover.
- A threshold override API proven to change state is not a fund drain until the
  downstream execution/receipt is demonstrated. Keep the two claims separate.
- Empty-list API responses do not prove BOLA; require a non-empty owner
  baseline or an owner-equivalent response.
- WebSocket handshake auth is checked against the matching REST requirement;
  writes require separate proof.
- Never persist raw provider keys, signatures, JWTs or cookies in findings,
  fixtures or docs; mask and hash them.

## Usage

```bash
# passive public-JS RPC key scan (read-only, no extra config)
python3 harness.py -t https://app.example --scope scope.yaml --modules offchain

# full off-chain auth config (state-changing probes need confirm flags)
python3 harness.py -t https://app.example --scope scope.yaml \
  --modules offchain --offchain offchain.json -o output/
```

Config schema and safety gates are documented at the top of
`modules/offchain_authz.py`. Validation requests go only to hosts permitted by
the installed scope/egress guard, and only use `eth_chainId`.
