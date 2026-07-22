"""Detector-as-data — a declarative spec compiles the *_scan envelope (#2068)."""

from __future__ import annotations

from audit_core.detector_spec import (
    SPECS,
    DetectorSpec,
    fold_into_static_analysis,
    run_spec,
    run_specs,
)

SRC = """
contract C {
    function login() external {
        require(tx.origin == owner);        // tx.origin auth — a finding
    }
    // require(tx.origin == x);             // commented out — NOT a finding
    function rng() external view returns (uint256) {
        return uint256(blockhash(block.number));
    }
}
"""


class TestRunSpec:
    def test_tx_origin_flagged(self):
        spec = next(s for s in SPECS if s.id == "tx-origin-auth")
        findings = run_spec(spec, [("C.sol", SRC)])
        assert len(findings) == 1  # the commented one is lexed away
        f = findings[0]
        assert f.detector == "tx-origin-authentication"
        assert f.severity == "high"
        assert "tx.origin" in f.description
        assert f.line > 0

    def test_lexed_source_excludes_comments(self):
        spec = DetectorSpec(
            id="x", pattern=r"\bDANGER\b", detector="d", dasp="DASP-0",
        )
        src = "contract C { /* DANGER */ uint x; }\n// DANGER\n"
        assert run_spec(spec, [("C.sol", src)]) == []

    def test_message_template(self):
        spec = DetectorSpec(
            id="x", pattern=r"foo", detector="d", dasp="DASP-0",
            message="found {match} here",
        )
        f = run_spec(spec, [("C.sol", "contract C { foo }")])[0]
        assert "found foo here" in f.description

    def test_function_scope(self):
        spec = DetectorSpec(
            id="x", pattern=r"\bselfdestruct\b", detector="sd", dasp="DASP-0",
            scope="function",
        )
        src = "contract C { function f() external { selfdestruct(payable(0)); } }"
        assert len(run_spec(spec, [("C.sol", src)])) == 1


class TestFoldAndBatch:
    def test_fold_into_static_analysis(self):
        spec = next(s for s in SPECS if s.id == "tx-origin-auth")
        findings = run_spec(spec, [("C.sol", SRC)])
        data = fold_into_static_analysis(None, spec, findings)
        assert data["runs"]
        assert data["runs"][-1]["tool"] == "tx-origin-auth"

    def test_run_specs_batch(self):
        out = run_specs(list(SPECS), [("C.sol", SRC)])
        assert set(out) == {s.id for s in SPECS}
        assert out["blockhash-randomness"]  # blockhash + block.number matched
