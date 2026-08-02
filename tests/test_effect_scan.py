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


# MAPPING_BAD: the flagship reentrancy shape — a *mapping* debit after the
# external call. Mapping declarations used to be dropped by the frontend, so
# `bal[msg.sender] -= amt` never classified as a state write and the textbook
# violation read as clean; the frontend now parses them (#2578). Pinned so a
# regression in mapping parsing surfaces here as a miss, not as silence. (#2743)
MAPPING_BAD = """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"""

# NESTED_MAPPING_BAD: the same shape debited through a nested mapping.
NESTED_MAPPING_BAD = """
contract Vault {
    mapping(address => mapping(address => uint256)) public allowance;
    function pull(address src, uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        allowance[src][msg.sender] -= a;
    }
}
"""

# MAPPING_GOOD: mapping debit *before* the call — CEI honoured, must stay clean
# so the mapping support above cannot be satisfied by flagging every mapping.
MAPPING_GOOD = """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw(uint256 a) external {
        balances[msg.sender] -= a;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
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


class TestMappingStateWrites:
    def test_mapping_debit_after_call_is_flagged(self):
        # The flagship CEI violation — `balances[msg.sender] = 0` after
        # `msg.sender.call` — must be reported. When mapping state vars were
        # invisible to the typed IR the write was classified PURE, so
        # `extcall_before_write()` returned False and the textbook reentrancy
        # bug read as a clean function. (#2743)
        violations = find_effect_violations([("Vault.sol", MAPPING_BAD)])
        assert [v.function for v in violations] == ["withdraw"]

    def test_nested_mapping_debit_after_call_is_flagged(self):
        # Same miss through a nested mapping (`allowance[src][msg.sender]`),
        # the shape an allowance/accounting contract actually uses. (#2743)
        violations = find_effect_violations([("Vault.sol", NESTED_MAPPING_BAD)])
        assert [v.function for v in violations] == ["pull"]

    def test_mapping_write_before_call_is_clean(self):
        # Mapping support must not become "any function touching a mapping" —
        # a correct checks-effects-interactions ordering stays clean, or the
        # detector trades a missed bug for a false alarm. (#2743)
        assert find_effect_violations([("Vault.sol", MAPPING_GOOD)]) == []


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


def test_findings_carry_their_source_file():
    """A finding with no ``file`` is unroutable. (#3348)

    Every effect-scan finding shipped with ``file: ""``, so the locus survived
    only inside the description prose: `validate` errored on it, the cross-tier
    dedup could not key it, and the p8 per-finding renderer had nothing to
    anchor. ``SourceUnit.path`` carried it all along.
    """
    src = """
    pragma solidity 0.8.0;
    contract Vault {
        mapping(address => uint256) public balance;
        function withdraw(uint256 amt) external {
            (bool ok, ) = msg.sender.call{value: amt}("");
            require(ok);
            balance[msg.sender] -= amt;
        }
    }
    """
    findings = scan_findings([("contracts/Vault.sol", src)])
    assert findings, "expected a CEI violation on this fixture"
    for f in findings:
        assert f.file == "contracts/Vault.sol", (
            f"finding must name its source file, got {f.file!r}"
        )
