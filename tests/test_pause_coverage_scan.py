"""Tests for the pause-coverage (advisory) detector (#3.1.56).

This pass is an opt-in standalone advisory (not folded into the ``scan_all``
zero-false-positive aggregate — see ``scan_all._INTENTIONALLY_UNREGISTERED``):
whether a permissionless value path *should* stay live while paused is a design
call, so it flags the inconsistency for an auditor to eyeball rather than
asserting a bug.

Positives cover a ``withdraw`` / ``redeem`` that omits the guard the contract
uses elsewhere. Negatives cover every case the pass must stay quiet on: the guard
present (modifier or inline), no pause mechanism at all, an access-controlled
admin path, an exempt (unpause / rescue / emergency) name, and a view function.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.pause_coverage_scan import (
    find_pause_coverage_issues,
    fold_into_static_analysis,
    scan_findings,
)

# ── positives ──────────────────────────────────────────────────────────────

WITHDRAW_UNGUARDED = """
contract Vault {
    mapping(address => uint256) balance;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { balance[msg.sender] += a; }
    function drain(address to, uint256 a) external {
        balance[msg.sender] -= a;
        IERC20(token).transfer(to, a);
    }
    address token;
}
"""

REDEEM_UNGUARDED_OZ = """
contract Vault is Pausable {
    IERC20 asset;
    function mintShares(uint256 a) external whenNotPaused {
        asset.transferFrom(msg.sender, address(this), a);
    }
    function redeem(address to, uint256 s) external {
        asset.transfer(to, s);
    }
}
"""

# ── negatives ──────────────────────────────────────────────────────────────

GUARDED_MODIFIER = """
contract Vault {
    mapping(address => uint256) balance;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { balance[msg.sender] += a; }
    function drain(address to, uint256 a) external whenNotPaused {
        balance[msg.sender] -= a;
        IERC20(token).transfer(to, a);
    }
    address token;
}
"""

GUARDED_INLINE = """
contract Vault {
    IERC20 token;
    bool public paused;
    function deposit(uint256 a) external { require(!paused()); token.transferFrom(msg.sender, address(this), a); }
    function drain(address to, uint256 a) external { require(!paused()); token.transfer(to, a); }
}
"""

NO_PAUSE_MECHANISM = """
contract Vault {
    mapping(address => uint256) balance;
    IERC20 token;
    function deposit(uint256 a) external { balance[msg.sender] += a; }
    function drain(address to, uint256 a) external { balance[msg.sender] -= a; token.transfer(to, a); }
}
"""

ADMIN_PATH = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function rescueTokens(address to, uint256 a) external onlyOwner { token.transfer(to, a); }
}
"""

EXEMPT_NAME = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function emergencyExit(uint256 a) external { token.transfer(msg.sender, a); }
}
"""

VIEW_ONLY = """
contract Vault {
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit() external whenNotPaused {}
    function quote(uint256 a) external view returns (uint256) { return a * 2; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_pause_coverage_issues([("T.sol", src)])}


class TestPositives:
    def test_withdraw_unguarded_flagged(self):
        assert _shapes(WITHDRAW_UNGUARDED) == {"unpausable-value-path"}

    def test_redeem_unguarded_oz_flagged(self):
        assert _shapes(REDEEM_UNGUARDED_OZ) == {"unpausable-value-path"}

    def test_rationale_names_the_function(self):
        issue = find_pause_coverage_issues([("T.sol", WITHDRAW_UNGUARDED)])[0]
        assert "drain" in issue.rationale


class TestNegatives:
    def test_safe_idioms_are_silent(self):
        for label, src in [
            ("guarded-modifier", GUARDED_MODIFIER),
            ("guarded-inline", GUARDED_INLINE),
            ("no-pause-mechanism", NO_PAUSE_MECHANISM),
            ("admin-path", ADMIN_PATH),
            ("exempt-name", EXEMPT_NAME),
            ("view-only", VIEW_ONLY),
        ]:
            assert find_pause_coverage_issues([(f"{label}.sol", src)]) == [], label


class TestFindingMetadata:
    def test_severity_confidence_tag_line(self):
        f = next(
            f for f in scan_findings([("m.sol", WITHDRAW_UNGUARDED)])
            if f.detector == "unpausable-value-path")
        assert f.severity == "medium"
        assert f.confidence == "low"
        assert f.description.startswith("[pause-coverage]")
        assert f.line > 0


class TestFold:
    def test_fold_appends_a_run(self):
        data = fold_into_static_analysis(
            None, scan_findings([("m.sol", WITHDRAW_UNGUARDED)]))
        run = next(r for r in data["runs"] if r["tool"] == "pause-coverage-scan")
        assert run["findings"]
