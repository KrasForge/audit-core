"""Tests for the aggregate composability-scan command (#528)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.composability_detectors import (
    run_composability_scan,
)

MIXED_SOL = """\
pragma solidity ^0.8.0;
import "@uniswap/v3-core/contracts/interfaces/IUniswapV3Pool.sol";
interface IAllowanceTransfer { function approve(address t, address s, uint160 a, uint48 e) external; }
contract Mixed {
    IUniswapV3Pool pool;
    IAllowanceTransfer constant permit2 = IAllowanceTransfer(0x000000000022D473030F116dDEE9F6B43aC78BA3);
    address public immutable spender;
    function price() external view returns (uint160 p) { (p,,,,,,) = pool.slot0(); }
    function setup(address token) external {
        permit2.approve(token, spender, type(uint160).max, type(uint48).max);
    }
}
"""


class TestRunComposabilityScan:
    def test_aggregate_shape(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Mixed.sol").write_text(MIXED_SOL)
        result = run_composability_scan(tmp_path, {})

        # All detector sections present.
        for key in (
            "returnValueAssumptions", "tokenCompatibilityMatrix",
            "readOnlyReentrancy", "permit2Usage", "integrationHazards",
            "ercComplianceDiff", "reentrancyLockScope", "summary",
        ):
            assert key in result, key

        summary = result["summary"]
        # Permit2 unbounded allowance + Uniswap v3 slot0 hazard both surfaced.
        assert summary["permit2Usage"] >= 1
        assert summary["integrationHazards"] >= 1
        assert isinstance(summary["highestSeverityCount"], int)

    def test_empty_repo(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Plain.sol").write_text("contract A {}")
        result = run_composability_scan(tmp_path, {})
        assert result["summary"]["integrationHazards"] == 0
        assert result["summary"]["permit2Usage"] == 0
