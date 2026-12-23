"""SolQL-lite MVP — declarative detectors over an AST fact schema (#2067)."""

from __future__ import annotations

from audit_core.logic.solql import extract_facts, functions_flagged, query
from audit_core.shape_ast import from_sources

SRC = """
contract Pool {
    uint256 private _reserve;
    function withdraw(uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        _reserve -= a;                      // reentrancy: write after call, no modifier
    }
    function setReserve(uint256 a) external {
        _reserve = a;                       // missing access control
    }
    function guarded(uint256 a) external onlyOwner {
        _reserve = a;
    }
    function safe() external view returns (uint256) {
        return _reserve;
    }
}
"""


class TestFacts:
    def test_fact_schema(self):
        facts = extract_facts(from_sources([("Pool.sol", SRC)]))
        assert ("Pool.withdraw",) in facts["external"]
        assert ("Pool.withdraw",) in facts["write_after_call"]
        assert ("Pool.guarded",) in facts["guarded"]


class TestDeclarativeDetectors:
    def test_reentrancy_query(self):
        flagged = functions_flagged([("Pool.sol", SRC)], "solql.reentrancy")
        assert "Pool.withdraw" in flagged

    def test_missing_access_control_query(self):
        flagged = functions_flagged([("Pool.sol", SRC)], "solql.missing-access-control")
        assert "Pool.setReserve" in flagged
        assert "Pool.guarded" not in flagged  # has onlyOwner

    def test_findings_carry_provenance(self):
        findings = query([("Pool.sol", SRC)])
        reentrancy = next(f for f in findings if f.detector == "solql.reentrancy")
        assert reentrancy.because  # base facts from the derivation


class TestDetectors:
    def test_reentrancy_needs_a_write_after_the_call(self):
        assert functions_flagged([("Pool.sol", SRC)], "solql.reentrancy") == {"Pool.withdraw"}

    def test_access_control_needs_an_unguarded_write(self):
        assert functions_flagged([("Pool.sol", SRC)], "solql.missing-access-control") == {
            "Pool.setReserve"}
