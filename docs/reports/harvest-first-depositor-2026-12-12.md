# Harvest Finance — first-depositor share inflation

- **Program:** Harvest Finance (Immunefi)
- **Asset:** `github.com/harvestfi/harvest-strategy` — `contracts/base/`
- **Severity:** Critical
- **Impact:** Direct theft of the first depositor's principal
- **Confidence:** code-level confirmed in the repo (`VaultV1`/`VaultV2` 0.8.26);
  live in-scope deployment not found (scope caveat below)
- **Date:** 2026-12-12

## Summary

`VaultV1._deposit` mints the first depositor `amount` shares 1:1. There are no
dead shares, no virtual shares/offset, and no minimum first deposit. An
attacker can deposit 1 wei, donate underlying to inflate `totalAssets`, and
make the next depositor's shares round to zero; the attacker then redeems the
entire vault, including the victim's principal. `VaultV2` and `HookVaultV2`
inherit the same first-deposit path, and the deployment flow
(`MegaFactory` / `RegularVaultFactory` / `scripts/01`, `scripts/02`) does not
seed the vault.

## Root cause

`contracts/base/VaultV1.sol` (`_deposit`, around line 270):

```solidity
uint256 toMint = totalSupply() == 0
    ? amount
    : amount.mul(totalSupply()).div(underlyingBalanceWithInvestment());
_mint(beneficiary, toMint);
```

The first branch gives `amount` shares for `amount` assets. `VaultV2`'s
conversion helpers have the same zero-supply special case and no virtual
offset:

```solidity
// contracts/base/VaultV2.sol
return totalAssets() == 0 || totalSupply() == 0
    ? _assets * (TEN ** decimals()) / (TEN ** ERC20Upgradeable(underlying()).decimals())
    : _assets * totalSupply() / totalAssets();
```

`VaultV1._withdraw` prices the exit pro-rata against the pre-burn
`totalSupply`. After the donation, a victim's `toMint` is
`victimDeposit * 1 / (donation + 1)`, which is zero for a donation at least as
large as the victim's deposit. The victim's assets stay in the vault and the
attacker's single share redeems them.

## PoC

Evidence: [`evidence/harvest-first-depositor/`](evidence/harvest-first-depositor/)
(`FirstDepositor.t.sol`, `LiveVaultFork.t.sol`, `setup.sh`,
`expected-output.txt`, `expected-live-fork-output.txt`).

### Local test

The test deploys a fresh `VaultProxy` → `VaultV2`, initializes it with a mock
18-decimal ERC20, and:

1. attacker deposits 1 wei → 1 share;
2. attacker donates `1000 ETH + 1` to the vault;
3. victim deposits `1000 ETH` → `toMint = 0`;
4. attacker redeems 1 share for the entire vault.

Result (`forge test --match-contract FirstDepositorTest -vvv`):

```
[PASS] test_firstDepositorInflatesSharePrice()
Logs:
  attacker initial: 1000000000000000000002
  attacker final:   2000000000000000000002
```

### Corroborating live example (older implementation — see scope caveat)

`LiveVaultFork.t.sol` forks Ethereum mainnet at **block 26615641** and runs the
same attack against the live Harvest `convex_ibEUR` vault
`0x8AA055990f9Ea583f4f5C86Fa4aD57898C18Ff21` (implementation
`0x9B3bE0cc5dD26fd0254088d03D8206792715588B`, underlying
`0x19b080FE1ffA0553469D20Ca36219F17Fcf03859`). At that block:

- vault `totalSupply() == 0`
- `underlyingBalanceWithInvestment() == 0` and strategy
  `investedUnderlyingBalance() == 0`
- strategy `depositArbCheck() == true`

The fork test executes the attack:

```
fork block: 26615641
vault totalSupply: 0
after first deposit; attacker shares: 1
donation transfer ok: true
totalSupply after donation: 1
victim shares: 0
attacker shares before exit: 1
attacker initial: 1000000000000000000002
attacker final:   2000000000000000000002
```

The victim's `1000 ETH` deposit minted **0 shares**; the attacker's single share
exited with `2000 ETH + 2 wei` — the victim's principal.

> **Scope caveat:** the live `convex_ibEUR` vault is an **older `Vault.sol`
> (0.5.16)** implementation (`0x9B3b…`), not the in-scope repo's
> `VaultV1.sol`/`VaultV2.sol` (0.8.26). The active funded vaults sampled use
> the **0.6.12** implementation (`0x0de5…`). The live fork test corroborates
> the bug pattern but does **not** prove the in-scope 0.8.26 code is deployed.
> The zero-supply vaults also have zero TVL and may be retired. The primary
> in-scope evidence is the local test against the repo's `VaultV2`.

## Live applicability

`MegaFactory.createRegularVault` and
`createRegularVaultUsingUpgradableStrategy` deploy and initialize the vault
(and strategy/pool) but never deposit into it. `RegularVaultFactory.deploy`
does the same. The deployment scripts `scripts/01-...` and `scripts/02-...`
call those factory methods and then only verify/register the addresses; they
do not seed the vault either.

Therefore a newly deployed vault has `totalSupply == 0` until the first
deposit. An attacker can be the first depositor (or front-run the first real
deposit, e.g. by watching the deployment event or the mempool) and execute the
attack. The same applies to any existing vault whose supply returns to zero
after a full exit. A code-level finding in the repo's 0.8.26
`VaultV1`/`VaultV2` applies to any **new deployment using that code**.

The live zero-supply examples found (`convex_ibEUR`, `convex_pBTC`,
`notional_USDC`) run the older 0.5.16 implementation; they are corroborating,
not in-scope deployments of the 0.8.26 code, and they have zero TVL. Existing
funded vaults are not directly affected.

## Why this is in scope

- Direct theft of user principal, not unclaimed yield.
- A code-level rounding/dead-shares flaw, not a basic economic attack: the
  attacker only needs to be first and to post a donation at least as large as
  the victim's deposit.
- The primary PoC is against the in-scope repo code (0.8.26); the live fork is
  corroborating an older 0.5.16 deployment. No live funds were touched; the
  fork test uses `deal` to fund the attacker/victim with the underlying
  (standard PoC convenience); the profit is the victim's deposit.
- **Scope question to confirm with the program:** the asset is the repository,
  not a list of deployed vaults. A code-level finding in the 0.8.26
  `VaultV1`/`VaultV2` may be eligible even without a live vault running that
  exact code; conversely, the old zero-TVL vaults may be out of scope. Do not
  submit the live-vault claim without that confirmation.

## Reproduction

From the evidence directory:

```sh
./setup.sh /tmp/harvest-first-depositor
```

It clones `harvestfi/harvest-strategy` and `forge-std`, installs the pinned
OZ packages (`@openzeppelin/contracts@4.9.6`,
`@openzeppelin/contracts-upgradeable@4.3.3`), copies both tests, and runs
`forge test --match-contract 'FirstDepositorTest|LiveVaultForkTest' -vvv`.
The live test forks mainnet via `https://ethereum-rpc.publicnode.com` and does
not broadcast anything.

## Remediation

- Use virtual shares/assets (OpenZeppelin ERC4626 `_decimalsOffset`), or mint
  dead shares to `address(0)` on the first deposit.
- Enforce a meaningful minimum first deposit, and seed the vault atomically in
  the deployment transaction.
- Optionally `require(toMint > 0)` in `_deposit` to block zero-share deposits
  (a virtual offset is the complete fix).
