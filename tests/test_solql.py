"""SolQL-lite MVP — declarative detectors over an AST fact schema (#2067)."""

from __future__ import annotations

from audit_core.logic.solql import extract_facts, functions_flagged, query
from audit_core.shape_ast import from_sources
from audit_core.shape_query import STDLIB, run_query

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


class TestParityWithShapeQueries:
    def test_reentrancy_parity(self):
        # The declarative SolQL detector agrees with the structural shape query.
        shapes = from_sources([("Pool.sol", SRC)])
        shape_q = next(q for q in STDLIB if q.id == "shape.reentrancy")
        shape_hits = {f"{m.module}.{m.function}" for m in run_query(shapes, shape_q)}
        solql_hits = functions_flagged([("Pool.sol", SRC)], "solql.reentrancy")
        assert shape_hits == solql_hits

    def test_access_control_parity(self):
        shapes = from_sources([("Pool.sol", SRC)])
        shape_q = next(q for q in STDLIB if q.id == "shape.unguarded-state-mutation")
        shape_hits = {f"{m.module}.{m.function}" for m in run_query(shapes, shape_q)}
        solql_hits = functions_flagged([("Pool.sol", SRC)], "solql.missing-access-control")
        assert shape_hits == solql_hits
