"""Tests for reentrancy static-analysis output (#259)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    fold_into_static_analysis,
    scan_findings,
    scan_repo,
)

READ_ONLY = """
contract Pool {
    uint256 private _reserve;
    function get_virtual_price() external view returns (uint256) { return _reserve; }
    function remove_liquidity(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        _reserve -= amount;
    }
}
"""

CROSS_FN = """
contract Bank {
    mapping(address => uint256) public balance;
    function withdraw(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external {
        balance[msg.sender] -= amount;
    }
}
"""


def test_findings_carry_path_and_state_var():
    findings = scan_findings([("Pool.sol", READ_ONLY)])
    assert findings
    f = findings[0]
    assert f.detector == "read-only-reentrancy"
    assert f.severity == "high"
    assert "_reserve" in f.description
    assert "reentry path" in f.description
    assert "DASP-1" in f.description
    assert f.confidence == "medium"


def test_cross_function_detector_name():
    findings = scan_findings([("Bank.sol", CROSS_FN)])
    detectors = {f.detector for f in findings}
    assert "cross-function-reentrancy" in detectors


def test_no_arrows_in_description():
    for f in scan_findings([("Bank.sol", CROSS_FN)]):
        assert "->" not in f.description


def test_fold_appends_run():
    findings = scan_findings([("Pool.sol", READ_ONLY)])
    data = fold_into_static_analysis(None, findings)
    run = data["runs"][-1]
    assert run["tool"] == "reentrancy-scan"
    assert run["findings"]


def test_fold_preserves_existing():
    findings = scan_findings([("Pool.sol", READ_ONLY)])
    existing = {"runs": [{"tool": "slither", "command": "", "pathFilters": [], "findings": []}]}
    data = fold_into_static_analysis(existing, findings)
    assert {r["tool"] for r in data["runs"]} == {"slither", "reentrancy-scan"}


def test_scan_repo_reads_sources(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Pool.sol").write_text(READ_ONLY)
    findings = scan_repo(tmp_path)
    assert any(f.detector == "read-only-reentrancy" for f in findings)
