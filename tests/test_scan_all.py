"""Tests for the aggregate scan runner (#456)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.scan_all import (
    fold_into_static_analysis,
    registered_tools,
    run_findings,
)

# A contract that trips several different passes at once.
MULTI = """
pragma solidity ^0.7.0;

contract Bad {
    address public owner;
    mapping(address => uint256) public credit;

    function setOwner(address o) external {
        owner = o;
    }

    function draw() external view returns (uint256) {
        return uint256(block.prevrandao) % 10;
    }

    function pay(address to, uint256 amount) external {
        to.transfer(amount);
    }
}
"""


def test_registry_covers_expected_tools():
    tools = registered_tools()
    for expected in (
        "oracle-scan", "arithmetic-scan", "access-scan", "proxy-scan",
        "dos-scan", "mev-scan", "lowlevel-scan", "randomness-scan", "vault-scan",
        "governance-scan", "bridge-scan", "gas-scan", "validation-scan",
        "nft-scan", "emergency-scan", "pragma-scan", "ethvalue-scan",
        "storage-scan", "encoding-scan", "rounding-scan", "token-scan",
        "signature-scan",
    ):
        assert expected in tools
    # no duplicate runs
    assert len(tools) == len(set(tools))


def test_run_findings_returns_one_entry_per_pass():
    results = run_findings([("Bad.sol", MULTI)])
    assert len(results) == len(registered_tools())
    tools = {t for t, _ in results}
    assert tools == set(registered_tools())


def test_multibug_fixture_trips_several_passes():
    results = dict(run_findings([("Bad.sol", MULTI)]))
    # pragma ^0.7.0 -> floating + outdated
    assert any(f.detector == "floating-pragma" for f in results["pragma-scan"])
    # block.prevrandao % -> weak randomness
    assert any(f.detector == "weak-randomness" for f in results["randomness-scan"])
    # to.transfer(amount) -> fixed-gas stipend
    assert any(f.detector == "fixed-gas-stipend" for f in results["gas-scan"])
    # setOwner stores an address with no zero check
    assert any(
        f.detector == "missing-zero-address-check"
        for f in results["validation-scan"])


def test_fold_appends_every_pass_run():
    results = run_findings([("Bad.sol", MULTI)])
    data = fold_into_static_analysis(None, results)
    tools = {r["tool"] for r in data["runs"]}
    assert tools == set(registered_tools())


def test_fold_preserves_existing_runs():
    existing = {"runs": [
        {"tool": "slither", "command": "", "pathFilters": [], "findings": []}]}
    data = fold_into_static_analysis(existing, run_findings([("Bad.sol", MULTI)]))
    assert any(r["tool"] == "slither" for r in data["runs"])
