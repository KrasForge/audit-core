"""Effect-ordered CEI / reentrancy checker (#2106)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.effect_scan import (
    find_effect_violations,
    fold_into_static_analysis,
    scan_findings,
)

# BAD: external call then a state write, no guard → CEI violation.
BAD = """
contract Pool {
    uint256 private _reserve;
    function withdraw(uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        _reserve -= a;
    }
}
"""

# GOOD: state write BEFORE the external call (checks-effects-interactions).
GOOD = """
contract Pool {
    uint256 private _reserve;
    function withdraw(uint256 a) external {
        _reserve -= a;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
    }
}
"""

# GUARDED: same as BAD but a nonReentrant modifier discharges the rule.
GUARDED = """
contract Pool {
    uint256 private _reserve;
    function withdraw(uint256 a) external nonReentrant {
        (bool ok,) = msg.sender.call{value: a}("");
        _reserve -= a;
    }
}
"""


class TestDetection:
    def test_bad_is_flagged(self):
        violations = find_effect_violations([("Pool.sol", BAD)])
        assert len(violations) == 1
        assert violations[0].function == "withdraw"

    def test_good_cei_is_clean(self):
        assert find_effect_violations([("Pool.sol", GOOD)]) == []

    def test_guarded_is_discharged(self):
        assert find_effect_violations([("Pool.sol", GUARDED)]) == []

    def test_no_external_call_is_clean(self):
        src = "contract C { uint x; function f(uint a) external { x = a; } }"
        assert find_effect_violations([("C.sol", src)]) == []


class TestFindings:
    def test_scan_findings_shape(self):
        findings = scan_findings([("Pool.sol", BAD)])
        assert findings
        f = findings[0]
        assert f.detector == "effect-ordering-cei"
        assert f.severity == "high"
        assert "CEI violation" in f.description

    def test_fold_into_static_analysis(self):
        findings = scan_findings([("Pool.sol", BAD)])
        data = fold_into_static_analysis(None, findings)
        assert data["runs"][-1]["tool"] == "effect-scan"
