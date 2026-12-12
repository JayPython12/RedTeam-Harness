# Harvest Finance — first-depositor share inflation

- **Program:** Harvest Finance (Immunefi)
- **Assets:** `harvest-strategy` (0.8.26), `harvest-strategy-arbitrum`
  (0.8.26), `harvest-strategy-polygon` (0.6.12); `harvest.finance`
- **Severity:** Critical
- **Impact:** Direct theft of the first depositor's principal
- **Confidence:** code-level confirmed; confirmed on Arbitrum against a live
  zero-supply vault (0.6.12) and a new vault deployed through the live
  factory (0.8.26)
- **Date:** 2026-12-12

## Summary

`VaultV1._deposit` mints the first depositor `amount` shares 1:1. There are no
dead shares, no virtual shares/offset, and no minimum first deposit. An
attacker can deposit 1 wei, donate underlying to inflate `totalAssets`, and
make the next depositor's shares round to zero; the attacker then exits with
the whole vault, including the victim's principal. `VaultV2`/`HookVaultV2`
inherit the path, and the deployment flow does not seed the vault.

The same first-deposit branch exists in the 0.8.26 code (Ethereum main repo
and Arbitrum repo) and the 0.6.12 code (Polygon repo, older Arbitrum
deployments).

## Root cause

`contracts/base/VaultV1.sol` (`_deposit`):

```solidity
uint256 toMint = totalSupply() == 0
    ? amount
    : amount.mul(totalSupply()).div(underlyingBalanceWithInvestment());
_mint(beneficiary, toMint);
```

`VaultV2`'s conversion helpers have the same zero-supply special case and no
virtual offset. `VaultV1._withdraw` prices the exit pro-rata against the
pre-burn `totalSupply`; after the donation a victim's `toMint` is
`victimDeposit * 1 / (donation + 1)`, zero for a donation at least as large as
the victim's deposit.

## PoC

Evidence: [`evidence/harvest-first-depositor/`](evidence/harvest-first-depositor/)
(`FirstDepositor.t.sol`, `LiveVaultFork.t.sol`, `LiveArbVaultFork.t.sol`,
`LiveArbFactoryFork.t.sol`, `setup.sh`, expected outputs).

### Local (in-scope 0.8.26 code)

The local test deploys a fresh `VaultProxy` → `VaultV2` with a mock 18-decimal
ERC20: attacker deposits 1 wei, donates `1000 ETH + 1`, victim deposits
`1000 ETH` → 0 shares, attacker redeems 1 share for the entire vault.

```
[PASS] test_firstDepositorInflatesSharePrice()
attacker initial: 1000000000000000000002
attacker final:   2000000000000000000002
```

### Live Arbitrum zero-supply vault (0.6.12) — primary live target

`LiveArbVaultFork.t.sol` forks Arbitrum (chainid **42161**) and attacks the
live Harvest `camelotV3_USDC_USDT` vault
`0x64769B9469A3F859320aD1811f08AbF6ACA5E991`
(implementation `0xea73d5c5496e5d310fb6f2e415a0505a6c90a01e`, 0.6.12;
underlying `0xf662d78C79F6a3a6Fa70160fcE1085A9218D114e`, `aUSDC-USDT`). At
the fork the vault had `totalSupply == 0`,
`underlyingBalanceWithInvestment() == 0`, and strategy `depositArbCheck() ==
true`; the vault is listed by the Harvest app API as an active pool.

```
[PASS] test_liveArbVaultFirstDepositor()
chainid: 42161
totalSupply: 0
attacker initial: 1000000000000000000002
attacker final:   2000000000000000000002
```

Victim deposits 1000 tokens → **0 shares**; the attacker's 1 share exits with
the entire vault (the victim's principal).

### Live Arbitrum 0.8.26 factory deployment — next-deployment proof

`LiveArbFactoryFork.t.sol` forks Arbitrum (chainid 42161) and uses the live
`VaultFactory` `0x61d568C11321d12E05959203f00F19E4bd628122`, whose
`vaultImplementation` is `0x350856A672e7bF7D7327c8a5e72Ac49833DBfB75`
(verified **0.8.26**, matching the in-scope Arbitrum repo). It impersonates
the whitelisted MegaFactory to deploy a fresh vault exactly as the factory
would, sets `investOnDeposit(false)` as governance (a valid vault setting that
isolates the first-deposit accounting), and runs the attack with WETH.

```
[PASS] test_liveArbFactoryNewVaultFirstDepositor()
new vault: 0x6a4301cb2B1454C08D7fC932D04396056a0F03dD
chainid: 42161
investOnDeposit after: false
attacker initial: 1000000000000000000002
attacker final:   2000000000000000000002
```

No existing zero-supply 0.8.26 vault was found (the active 0.8.26 vaults are
seeded); this demonstrates the next factory deployment is vulnerable until
its first deposit.

### Corroborating Ethereum example (older 0.5.16)

`LiveVaultFork.t.sol` runs the same attack against the live Ethereum
`convex_ibEUR` vault `0x8AA055990f9Ea583f4f5C86Fa4aD57898C18Ff21`
(implementation `0x9B3b…`, 0.5.16). It is corroborating only: the old
implementation is not the in-scope 0.8.26 code.

## Implementation / scope matrix

| Deployment | Code version | Example | Notes |
|---|---|---|---|
| Ethereum `convex_ibEUR`/`convex_pBTC` | 0.5.16 | `0x8AA0…`/`0xc7fc…` | older, likely out of scope |
| Ethereum active vaults | 0.6.12 | impl `0x0de5…` | deployed, not repo current |
| Arbitrum zero-supply vaults | 0.6.12 | `0x6476…`, `0x57E6…`, `0xF053…` (3) | live Harvest vaults; 0.6.12 code is in the in-scope Polygon repo; all `depositArbCheck=true` |
| Polygon zero-supply vaults | 0.6.12 | none found (30 vaults scanned) | scan 2026-12-12 |
| Arbitrum active 0.8.26 vaults | 0.8.26 | impl `0x3508…`/`0x3eC0…`/`0x22F6…` | all seeded; no zero-supply one |
| Arbitrum factory deployment | 0.8.26 | `VaultFactory 0x61d5…` | next deployment is vulnerable; proven on a fork |

The program lists the repositories, not a list of deployed vaults. The live
0.6.12 vault is a real Harvest deployment of the in-scope Polygon code; the
0.8.26 implementation is live on Arbitrum, but no existing 0.8.26 vault is
currently unseeded. Confirm with the program whether a zero-TVL live vault or
a fork-deployed next vault is eligible before submitting.

## Why this is in scope

- Direct theft of user principal, not unclaimed yield.
- A code-level rounding/dead-shares flaw, not a basic economic attack: the
  attacker only needs to be first and to post a donation at least as large as
  the victim's deposit.
- Confirmed on a live Arbitrum zero-supply vault and against the live 0.8.26
  factory implementation. No live funds were touched; all tests are forks.

## Submission readiness / eligibility

Public program wording (Immunefi, checked 2026-12-12):

- Assets: `harvest-strategy`, `harvest-strategy-polygon`,
  `harvest-strategy-arbitrum` (two entries), `harvest.finance`.
- Critical impact: "Direct theft of any user funds, whether at rest or in
  motion, other than unclaimed yield"; PoC required; all testing must be on
  local forks.
- Program overview: "Only contracts in active use are within the scope of the
  bug bounty."
- Critical smart-contract reward: 10% of funds directly affected, capped at
  $100,000, with a minimum payout of $50,000.

Eligibility matrix for this report:

| Evidence | Status | Open question |
|---|---|---|
| Live Arbitrum `camelotV3_USDC_USDT` vault `0x6476…` (0.6.12, zero supply) | live Harvest vault; listed as an active pool by the Harvest app API; `depositArbCheck=true` | zero current TVL — is it "in active use" for the program? |
| Live Arbitrum `VaultFactory 0x61d5…` → 0.8.26 implementation `0x3508…` | factory and implementation are live; next deployment is vulnerable (fork-proven) | is a not-yet-deployed next vault eligible, or only deployed assets? |
| Local 0.8.26 `VaultV2` PoC | in-scope repo code | none |

Recommendation: submit as **Critical — direct theft of user funds**, using the
live zero-supply vault as the primary target and the 0.8.26 factory deployment
as the next-deployment proof. Ask the triager to confirm the two eligibility
questions above in the report itself; do not claim current funds are at risk in
the zero-TVL vault. If the program rejects zero-TVL/fork-deployment evidence,
the finding remains a code-level critical but may not be payable under the
"active use" / economic-damage rules.

## Reproduction

```sh
./setup.sh /tmp/harvest-first-depositor
```

It clones `harvestfi/harvest-strategy` and `forge-std`, installs the pinned
OZ packages (`@openzeppelin/contracts@4.9.6`,
`@openzeppelin/contracts-upgradeable@4.3.3`), copies the tests, and runs
`forge test --match-contract
'FirstDepositorTest|LiveVaultForkTest|LiveArbVaultForkTest|LiveArbFactoryForkTest'
-vvv`. The live tests fork Ethereum/Arbitrum via public RPCs and do not
broadcast.

## Remediation

- Use virtual shares/assets (OpenZeppelin ERC4626 `_decimalsOffset`), or mint
  dead shares to `address(0)` on the first deposit.
- Enforce a meaningful minimum first deposit, and seed the vault atomically in
  the deployment transaction.
- Optionally `require(toMint > 0)` in `_deposit` to block zero-share deposits
  (a virtual offset is the complete fix).
