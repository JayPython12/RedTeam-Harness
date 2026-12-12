#!/usr/bin/env python3
"""Behavioural tests for src_audit.py (source-assisted sinks)."""
import json
import os
import sys
import tempfile

sys.path.insert(0, ".")
import src_audit as S  # noqa: E402

PHP = """<?php
function handle() {
  system($_GET['cmd']);
  $wpdb->query("SELECT * FROM t WHERE id=".$_GET['id']);
  $x = unserialize($_POST['data']);
  include($_REQUEST['page']);
}
"""

JS = """function render(x) {
  eval(location.hash);
  return <div dangerouslySetInnerHTML={{__html: x}} />;
}
"""

PY = """import pickle, subprocess
def load(request):
    return pickle.loads(request.data)
def run(cmd):
    return subprocess.run(cmd, shell=True)
"""

ENV = """AWS_KEY=AKIAABCDEFGHIJKLMNOP
-----BEGIN RSA PRIVATE KEY-----
"""

SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Vault {
    modifier whenNotPaused() { _; }
    function initialize(address owner) external { }
    function swap(address token, uint256 amount, uint256 minOut) external
        whenNotPaused { minOut = 0; }
    function deposit(address token, uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }
    function check() external view {
        require(address(this).balance == expected);
        (uint80 id, int256 answer,,,) = feed.latestRoundData();
        uint64 small = uint64(amount);
        uint256 s = convertToShares(amount);
        rewardRate = rate;
        uint256 t = totalSupply();
        Token2022(token).transfer(to, amount);
    }
}
"""

SOL_SAFE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SafeVault is Initializable {
    function initialize(address owner) external initializer onlyOwner { }
    function deposit(address token, uint256 amount) external {
        uint256 before = token.balanceOf(address(this));
        token.transferFrom(msg.sender, address(this), amount);
        uint256 received = token.balanceOf(address(this)) - before;
        balances[msg.sender] += received;
        require(minOut >= minimumOut, "slippage");
    }
    function price() external view returns (uint256) {
        (uint80 id, int256 answer,, uint256 updatedAt, uint80 answeredInRound) =
            feed.latestRoundData();
        require(updatedAt + 1 hours >= block.timestamp);
        require(answeredInRound >= id);
        return uint256(answer);
    }
}
"""

VAULT_FIRST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract InflationVault {
    mapping(address => uint256) public balanceOf;
    uint256 internal _totalSupply;
    uint256 public totalAssets;
    function totalSupply() public view returns (uint256) { return _totalSupply; }
    function deposit(uint256 amount) external {
        uint256 toMint = totalSupply() == 0 ? amount : amount * totalSupply() / totalAssets;
        _totalSupply += toMint;
        balanceOf[msg.sender] += toMint;
    }
}
"""

SAFE_INFLATION = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SafeInflationVault {
    uint256 internal _totalSupply;
    uint256 public totalAssets;
    uint256 public constant decimalsOffset = 3;
    function totalSupply() public view returns (uint256) { return _totalSupply; }
    function deposit(uint256 amount) external {
        uint256 toMint = totalSupply() == 0
            ? amount * 10 ** decimalsOffset
            : amount * totalSupply() / totalAssets;
        _totalSupply += toMint;
    }
}
"""

RUST = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub position: Account<'info, Position>,
    #[account(init_if_needed)]
    pub pool: AccountInfo<'info>,
    pub user: UncheckedAccount<'info>,
}
pub fn crank(ctx: Context<Deposit>) -> Result<()> {
    let amount: u128 = 1;
    let short = amount as u64;
    close_account(remaining_accounts)?;
    transfer_checked(accounts)?;
    Ok(())
}
#[account(seeds = [user], bump)]
pub struct Pda;
"""


def main():
    with tempfile.TemporaryDirectory() as d:
        files = {
            "plugin.php": PHP,
            "app.js": JS,
            "util.py": PY,
            "config.env": ENV,
            "Vault.sol": SOL,
            "SafeVault.sol": SOL_SAFE,
            "InflationVault.sol": VAULT_FIRST,
            "SafeInflationVault.sol": SAFE_INFLATION,
            "program.rs": RUST,
        }
        for name, content in files.items():
            with open(os.path.join(d, name), "w") as fh:
                fh.write(content)

        findings = S.scan(d)
        titles = [f["title"] for f in findings]

        def titles_in(name):
            return [f["title"] for f in findings
                    if os.path.basename(f["file"]) == name]

        safe = titles_in("SafeVault.sol")
        checks = [
            any("command execution" in t for t in titles),
            any("SQL query concatenates" in t for t in titles),
            any("unserialize" in t for t in titles),
            any("include/require" in t for t in titles),
            any("eval() with browser" in t for t in titles),
            any("dangerouslySetInnerHTML" in t for t in titles),
            any("pickle.loads" in t for t in titles),
            any("shell=True" in t for t in titles),
            any("AWS access key" in t for t in titles),
            any("Private key" in t for t in titles),
            # Solidity / EVM DeFi
            any("Slippage bound set to zero" in t for t in titles),
            any("initializer may be front-run" in t for t in titles),
            any("Strict balance equality" in t for t in titles),
            any("Price feed read without" in t for t in titles),
            any("Unsafe integer downcast" in t for t in titles),
            any("Token-2022 transfer fee" in t for t in titles),
            any("requested, not received" in t for t in titles),
            any("first-depositor inflation" in t for t in titles),
            any("First deposit mints 1:1" in t for t in titles),
            not any("First deposit mints 1:1" in t
                    for t in titles_in("SafeInflationVault.sol")),
            any("share supply is zero" in t for t in titles),
            any("skip the pause check" in t for t in titles),
            # Solana / Anchor
            any("Unchecked/zeroed account" in t for t in titles),
            any("Re-initialisable account" in t for t in titles),
            any("truncation" in t for t in titles),
            any("Permissionless crank" in t for t in titles),
            any("Closing a token account" in t for t in titles),
            any("PDA seeds" in t for t in titles),
            any("Position/pool relationship" in t for t in titles),
            # Safe negative: guarded patterns must not be reported.
            not any("requested, not received" in t for t in safe),
            not any("Price feed read without" in t for t in safe),
            not any("initializer may be front-run" in t for t in safe),
            not any("Slippage bound set to zero" in t for t in safe),
            all(f["fingerprint"] for f in findings),
            len({f["fingerprint"] for f in findings}) == len(findings),
        ]
        ok = all(checks)
        print(f"[{'PASS' if ok else 'FAIL'}] source sinks: {len(findings)} findings")
        if not ok:
            print("  checks:", checks)
            print("  titles:", titles)

        out = os.path.join(d, "findings.json")
        sys.argv = ["src_audit.py", d, "-o", out]
        S.main()
        written = json.load(open(out))
        cli_ok = len(written) == len(findings)
        print(f"[{'PASS' if cli_ok else 'FAIL'}] CLI JSON output: {len(written)}")

    print("\nRESULT:", "ALL PASS" if ok and cli_ok else "FAILURES")
    return 0 if ok and cli_ok else 1


if __name__ == "__main__":
    sys.exit(main())
