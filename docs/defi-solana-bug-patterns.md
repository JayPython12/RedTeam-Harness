# DeFi / Solana bug patterns

Recurring classes seen across DeFi and Solana reviews, and how the harness
looks for them. Source rules live in `src_audit.py` (candidates for manual
review, not proof); on-chain checks live in `defi_depth.py` /
`defi_advanced.py`; confirmation belongs in `defi_poc.py` (Foundry) or a
reproducible transaction.

| # | Pattern | Finding class | Automated coverage | Notes |
|---|---------|---------------|--------------------|-------|
| 1 | Position not tied to its pool | `solana-account` | `rs-has-one-pool` (LOW) | Flags position-like accounts in an `Accounts` struct when the file has no `has_one`/`constraint`. |
| 2 | User PDA from an argument | `solana-account` | `rs-pda-from-arg` | Flags `seeds = [...]` using `user`/`authority`/`owner`/`admin` without `.key()`. Derive from `signer.key()` + canonical bump. |
| 3 | No owner check on unchecked accounts | `solana-account` | `rs-unchecked-account` | `UncheckedAccount`/`AccountInfo` without owner/address/seeds constraints. |
| 4 | Zeroed account passes the type check | `solana-account` | `rs-unchecked-account` | Same rule; assert discriminator and reject default/zeroed accounts. |
| 5 | Front-run one-time init | `defi-init` | `rs-init-if-needed`, `sol-initialize-unguarded` | `init_if_needed` or an unguarded `initialize()`; require an `is_initialized` flag and authorised caller. |
| 6 | Permissionless crank moves funds | `defi-access-control` | `rs-crank-auth` | Flags `crank/harvest/rebalance/claim/settle/liquidate`; verify the keeper/authority. |
| 7 | Swap skips the pause check | `defi-access-control` | `sol-pause-skip` (LOW) | Fires only in files that define `whenNotPaused`; confirm the modifier on the actual entrypoint (multi-line signatures need care). |
| 8 | Withdraw skips the deposit minimum | `defi-accounting` | manual | Review every entrypoint that moves value, not just `deposit`. |
| 9 | Requested amount booked, not received | `defi-accounting` | `sol-requested-not-received` | Flags `transferFrom(...amount)` plus `+= amount` when no balance delta is measured (fee-on-transfer/rebasing tokens). |
| 10 | Rewards added at 0 share supply | `defi-accounting` | `sol-reward-zero-supply` | Flags reward-rate updates in a file that uses `totalSupply` without a zero-supply guard. |
| 11 | First depositor inflates the price | `defi-accounting` | `sol-first-deposit-mint`, `sol-first-depositor`, `defi_depth.check_unseeded_vault` | Flags `totalSupply()==0` 1:1 first mints and unseeded on-chain vaults; confirm with `examples/labs/defi-foundry/test/LiveVaultFork.t.sol`. |
| 12 | 1-token donation breaks strict equality | `defi-accounting` | `sol-donation-equality` | Flags `==`/`!=` comparisons against `address(this).balance` or `balanceOf(address(this))`. |
| 13 | Closed token account blocks settlement | `solana-account` | `rs-close-account` | Flags `close_account`; recreate/verify the ATA or pin the destination. |
| 14 | `min_out` set to 0 | `defi-slippage` | `sol-minout-zero` | Flags `minOut`/`amountOutMin`/`minReturn` assigned 0 or passed as `: 0`. |
| 15 | Oracle accepts an older price | `defi-oracle` | `sol-oracle-staleness`, `defi_depth.check_oracle` | Flags `latestRoundData()` when the file never mentions `updatedAt`/`answeredInRound`; the on-chain module checks round freshness. |
| 16 | Silent `u64` cast truncation | `defi-accounting` | `rs-u64-cast`, `sol-unsafe-downcast` | `as u64` / narrowing casts; ignore timestamps and `require`-guarded casts. |
| 17 | Rounding in the user's favour | `defi-accounting` | `sol-user-favoured-rounding` | Flags share conversions without an explicit `Rounding.Up/Down` or `mulDiv` direction. |
| 18 | Token-2022 fees not counted | `token-2022` | `rs-transfer-checked`, `sol-token2022-fee` | Read the actual received amount or the TransferFee config before crediting. |

## Confirming a candidate

Source rules produce `confidence: candidate`. A report should only promote a
candidate after one of:

- a local Foundry PoC against the deployed/forked code
  (`DEFI_POC_PROJECT` + `DEFI_POC_MATCH`, gated by `ALLOW_FOUNDRY=1`), or
- a reproducible on-chain or transaction-level demonstration with a control.

The bundled `examples/labs/defi-foundry/` lab demonstrates the reentrancy
path end to end (`verify_defi_foundry_live.py`).
