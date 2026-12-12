// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface AggregatorV3Interface {
    function decimals() external view returns (uint8);
    function description() external view returns (string memory);
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt,
                 uint256 updatedAt, uint80 answeredInRound);
}

/// @notice Settable Chainlink-shaped aggregator for the lab.
/// @dev Intentionally allows stale rounds so the consumer bug is visible.
contract MockAggregator {
    uint80 public roundId = 1;
    int256 public answer;
    uint256 public updatedAt;
    uint80 public answeredInRound = 1;
    uint8 public decimals = 8;
    string public description = "MOCK / USD";

    constructor(int256 _answer, uint256 _updatedAt) {
        answer = _answer;
        updatedAt = _updatedAt;
    }

    function setRound(uint80 id, int256 newAnswer, uint256 newUpdatedAt,
                      uint80 answered) external {
        roundId = id;
        answer = newAnswer;
        updatedAt = newUpdatedAt;
        answeredInRound = answered;
    }

    function latestRoundData()
        external
        view
        returns (uint80, int256, uint256, uint256, uint80)
    {
        return (roundId, answer, updatedAt, updatedAt, answeredInRound);
    }
}

/// @notice Consumer that trusts the feed without freshness or round checks.
/// @dev Intentionally vulnerable; deploy only on an isolated lab chain.
contract StaleOracleConsumer {
    AggregatorV3Interface public immutable oracle;

    constructor(AggregatorV3Interface _oracle) {
        oracle = _oracle;
    }

    function price() external view returns (int256) {
        (, int256 answer,,,) = oracle.latestRoundData();
        return answer; // no updatedAt / answeredInRound validation
    }
}
