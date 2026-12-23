"""Portable shape queries, folded through pack_bridge (#2070)."""

from __future__ import annotations

from audit_core.pack_bridge import bridge_findings
from audit_core.shape_ast import from_sources
from audit_core.shape_query import (
    STDLIB,
    ShapeQuery,
    as_pack_payload,
    run_query,
    scan_sources,
    to_findings,
)

VULN = """
contract Pool {
    uint256 private _reserve;
    function withdraw(uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        _reserve -= a;                 // write after call, guard is on ok not on entry
    }
    function setReserve(uint256 a) external {
        _reserve = a;                  // unguarded external state mutation
    }
    function guarded(uint256 a) external onlyOwner {
        _reserve = a;
    }
}
"""


class TestQueries:
    def test_reentrancy_shape_flags_withdraw(self):
        shapes = from_sources([("Pool.sol", VULN)])
        q = next(q for q in STDLIB if q.id == "shape.reentrancy")
        matches = run_query(shapes, q)
        assert any(m.function == "withdraw" for m in matches)

    def test_unguarded_mutation_flags_setter_not_guarded(self):
        shapes = from_sources([("Pool.sol", VULN)])
        q = next(q for q in STDLIB if q.id == "shape.unguarded-state-mutation")
        flagged = {m.function for m in run_query(shapes, q)}
        assert "setReserve" in flagged
        assert "guarded" not in flagged  # has onlyOwner modifier

    def test_custom_query(self):
        shapes = from_sources([("Pool.sol", VULN)])
        q = ShapeQuery("x.has-calls", "misc", "low", "makes a call",
                       lambda s, f: bool(f.calls))
        assert {m.function for m in run_query(shapes, q)} == {"withdraw"}


class TestFindings:
    def test_findings_shape(self):
        findings = scan_sources([("Pool.sol", VULN)])
        assert findings
        f = findings[0]
        assert set(f) >= {"detector", "category", "severity", "confidence", "message", "file", "line"}
        assert f["file"] == "Pool.sol"
        assert f["line"] > 0

    def test_findings_carry_query_id(self):
        findings = to_findings(from_sources([("Pool.sol", VULN)]), file="Pool.sol")
        assert any(f["detector"] == "shape.reentrancy" for f in findings)


class TestPackBridgeFold:
    def test_folds_into_candidates_not_validated(self):
        findings = scan_sources([("Pool.sol", VULN)])
        payload = as_pack_payload(findings, pack="shape")
        bridged = bridge_findings(payload, pack="shape")
        assert bridged["findings"] == []
        assert bridged["candidates"]
        assert all(bf.get("pack") == "shape" for bf in bridged["candidates"])
