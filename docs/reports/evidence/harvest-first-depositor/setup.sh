#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="${1:-/tmp/harvest-first-depositor}"

rm -rf "$work"
mkdir -p "$work"
cd "$work"

git clone --depth 1 https://github.com/harvestfi/harvest-strategy.git harvest
git clone --depth 1 https://github.com/foundry-rs/forge-std.git forge-std
npm init -y >/dev/null
npm install --silent @openzeppelin/contracts@4.9.6 \
  @openzeppelin/contracts-upgradeable@4.3.3

mkdir -p src test lib
ln -sfn "$work/harvest/contracts" lib/harvest
ln -sfn "$work/forge-std" lib/forge-std
cp "$here"/*.t.sol test/

cat > foundry.toml <<'EOF'
[profile.default]
src = "src"
test = "test"
out = "out"
libs = ["lib", "node_modules"]
optimizer = true
optimizer_runs = 200
remappings = [
  "forge-std/=lib/forge-std/src/",
  "harvest/=lib/harvest/",
  "@openzeppelin/contracts/=node_modules/@openzeppelin/contracts/",
  "@openzeppelin/contracts-upgradeable/=node_modules/@openzeppelin/contracts-upgradeable/"
]
EOF

forge test --match-contract 'FirstDepositorTest|LiveVaultForkTest|LiveArbVaultForkTest|LiveArbFactoryForkTest' -vvv
