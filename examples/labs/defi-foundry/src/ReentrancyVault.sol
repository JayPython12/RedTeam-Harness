// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Minimal ETH vault with the classic checks-effects-interactions bug:
/// the sender's balance is cleared *after* the external transfer, so a
/// reentrant receiver can withdraw repeatedly.
/// @dev Intentionally vulnerable; deploy only on an isolated lab chain.
contract ReentrancyVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");

        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");

        balances[msg.sender] = 0; // too late: reentrancy already happened
    }
}
