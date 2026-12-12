// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {
    AggregatorV3Interface,
    MockAggregator,
    StaleOracleConsumer
} from "../src/StaleOracleLab.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
}

contract StaleOracleTest {
    Vm private constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function test_stalePriceAccepted() public {
        MockAggregator feed = new MockAggregator(2000e8, block.timestamp);
        StaleOracleConsumer consumer =
            new StaleOracleConsumer(AggregatorV3Interface(address(feed)));

        // Two days pass; the feed is never refreshed.
        vm.warp(block.timestamp + 2 days);
        feed.setRound(1, 2000e8, block.timestamp - 2 days, 1);

        require(consumer.price() == 2000e8, "consumer rejected stale price");
    }
}
