// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Like {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @notice Minimal vault with the classic first-depositor share inflation bug:
/// the first deposit mints `amount` shares 1:1, with no dead shares or virtual
/// offset. A donation then makes the next depositor's shares round to zero.
/// @dev Intentionally vulnerable; deploy only on an isolated lab chain.
contract InflationVault {
    IERC20Like public immutable asset;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    constructor(address _asset) {
        asset = IERC20Like(_asset);
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function deposit(uint256 amount) external returns (uint256 shares) {
        require(amount > 0, "zero deposit");
        shares = totalSupply == 0
            ? amount
            : amount * totalSupply / totalAssets();
        totalSupply += shares;
        balanceOf[msg.sender] += shares;
        require(asset.transferFrom(msg.sender, address(this), amount), "pull failed");
    }

    function withdraw(uint256 shares) external returns (uint256 assets) {
        require(shares > 0 && balanceOf[msg.sender] >= shares, "bad shares");
        assets = totalAssets() * shares / totalSupply;
        totalSupply -= shares;
        balanceOf[msg.sender] -= shares;
        require(asset.transfer(msg.sender, assets), "send failed");
    }
}
