# Foundry DeFi lab

Deliberately vulnerable contracts (reentrancy, stale oracle, first-depositor
inflation) used to validate the harness's Foundry PoC path (`defi_poc`) and the
on-chain checks without third-party code or a mainnet fork.

- `src/ReentrancyVault.sol` — writes the balance after the external call.
- `test/Reentrancy.t.sol` — attacker contract re-enters `withdraw()` to drain
  the vault; assertions encode the impact (vault empty, attacker profitable).
- `src/StaleOracleLab.sol` + `test/StaleOracle.t.sol` — a consumer that accepts
  a price whose `updatedAt` is two days old; mirrors the oracle-staleness
  pattern the on-chain modules look for.
- `src/InflationVault.sol` + `test/FirstDepositor.t.sol` — first deposit mints
  1:1; a donation makes the next depositor mint zero shares.
- `test/LiveVaultFork.t.sol` — generic, env-gated fork runner for the same
  attack against a real vault:
  ```sh
  FORK_RPC=https://arb1.arbitrum.io/rpc \
  VAULT=0x... UNDERLYING=0x... BALANCE_SLOT=0 \
  forge test --match-test testForkFirstDepositor -vv
  ```
  Use `WHALE=0x...` instead of `BALANCE_SLOT` if the token's balance mapping is
  not in slot 0. Without the env vars the test returns, so the normal gate
  stays green.

Run it directly:

```sh
forge test -vv
```

Or let the harness drive it:

```sh
ALLOW_FOUNDRY=1 \
DEFI_POC_PROJECT=examples/labs/defi-foundry \
DEFI_POC_MATCH=test_reentrancyDrainsVault \
python3 harness.py --targets targets.example.yaml --modules defi_poc
```

`verify_defi_foundry_live.py` spins a temporary Anvil node, runs the PoC, and
asserts `defi_poc` reports a CRITICAL confirmation. It skips cleanly when
`forge`/`anvil` are not installed.
