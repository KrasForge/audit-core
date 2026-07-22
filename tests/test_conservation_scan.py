"""Linear/affine asset-conservation checker (#2105)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.conservation_scan import (
    find_conservation_issues,
    fold_into_static_analysis,
    scan_findings,
)

# BAD: credits totalSupply with no inflow / debit → inflation.
INFLATE = """
contract Token {
    uint256 public totalSupply;
    function inflate(uint256 a) external {
        totalSupply += a;
    }
}
"""

# GOOD: the credit is sourced by a transferFrom inflow.
DEPOSIT = """
contract Vault {
    uint256 public totalSupply;
    function deposit(uint256 a) external {
        token.transferFrom(msg.sender, address(this), a);
        totalSupply += a;
    }
}
"""

# GOOD: payable function sources the credit with msg.value.
PAYABLE = """
contract Vault {
    uint256 public totalSupply;
    function mint() external payable {
        totalSupply += msg.value;
    }
}
"""


class TestDetection:
    def test_inflation_flagged(self):
        issues = find_conservation_issues([("Token.sol", INFLATE)])
        assert len(issues) == 1
        assert issues[0].kind == "inflation"
        assert issues[0].function == "inflate"

    def test_transferfrom_inflow_is_clean(self):
        assert find_conservation_issues([("Vault.sol", DEPOSIT)]) == []

    def test_payable_inflow_is_clean(self):
        assert find_conservation_issues([("Vault.sol", PAYABLE)]) == []

    def test_no_credit_is_clean(self):
        src = "contract C { uint x; function f() external view returns (uint) { return x; } }"
        assert find_conservation_issues([("C.sol", src)]) == []


class TestFindings:
    def test_scan_findings(self):
        findings = scan_findings([("Token.sol", INFLATE)])
        assert findings and findings[0].detector == "asset-conservation"
        assert findings[0].severity == "high"

    def test_fold(self):
        data = fold_into_static_analysis(None, scan_findings([("Token.sol", INFLATE)]))
        assert data["runs"][-1]["tool"] == "conservation-scan"
