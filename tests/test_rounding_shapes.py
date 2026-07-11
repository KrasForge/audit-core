"""Tests for the known-bad precision shapes (#236)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.rounding_scan import find_precision_shapes


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_precision_shapes(src, "V.sol")}


class TestDivBeforeMul:
    def test_bad_flags(self):
        assert "div-before-mul" in _shapes("uint x = a / b * c;")

    def test_safe_mul_first_quiet(self):
        assert "div-before-mul" not in _shapes("uint x = a * c / b;")

    def test_single_division_in_parens_quiet(self):
        assert "div-before-mul" not in _shapes("uint x = a / (b * c);")


class TestUncheckedSubAfterDiv:
    def test_bad_flags(self):
        src = "function f() public { unchecked { rem = balance - amount / rate; } }"
        assert "unchecked-sub-after-div" in _shapes(src)

    def test_checked_is_quiet(self):
        src = "function f() public { rem = balance - amount / rate; }"
        assert "unchecked-sub-after-div" not in _shapes(src)

    def test_unchecked_without_division_quiet(self):
        src = "function f() public { unchecked { rem = balance - amount; } }"
        assert "unchecked-sub-after-div" not in _shapes(src)


class TestFirstDepositorInflation:
    def test_bad_flags(self):
        src = """
        function deposit(uint assets) public returns (uint shares) {
            shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets;
        }
        """
        assert "first-depositor-inflation" in _shapes(src)

    def test_mitigated_is_quiet(self):
        src = """
        uint public constant MINIMUM_LIQUIDITY = 1000;
        function deposit(uint assets) public returns (uint shares) {
            shares = totalSupply == 0 ? assets - MINIMUM_LIQUIDITY : assets * totalSupply / totalAssets;
        }
        """
        assert "first-depositor-inflation" not in _shapes(src)

    def test_no_zero_branch_quiet(self):
        src = "function deposit(uint a) public { shares = a; }"
        assert "first-depositor-inflation" not in _shapes(src)

    def test_sibling_mitigation_does_not_mask_unguarded_contract(self):
        # #1064: a mitigated vault must not suppress the finding for an unguarded
        # vault in the same file — the check is scoped per contract.
        src = """
        contract SafeVault {
            uint256 private immutable _decimalsOffset = 6;
            function deposit(uint assets) public returns (uint shares) {
                shares = totalSupply == 0
                    ? assets * 10 ** _decimalsOffset
                    : assets * totalSupply / totalAssets;
            }
        }
        contract UnsafeVault {
            function deposit(uint assets) public returns (uint shares) {
                shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets;
            }
        }
        """
        issues = find_precision_shapes(src, "V.sol")
        inflation = [i for i in issues if i.shape == "first-depositor-inflation"]
        assert len(inflation) == 1
        # the surviving finding is the UnsafeVault branch, not SafeVault's
        assert "_decimalsOffset" not in inflation[0].snippet


class TestRoundTripConversion:
    def test_bad_flags(self):
        src = """
        function loop(uint assets) public returns (uint) {
            uint s = convertToShares(assets);
            return convertToAssets(s);
        }
        """
        assert "round-trip-conversion" in _shapes(src)

    def test_single_direction_quiet(self):
        src = """
        function toShares(uint assets) public returns (uint) {
            return convertToShares(assets);
        }
        """
        assert "round-trip-conversion" not in _shapes(src)


def test_issue_to_dict_shape():
    issue = find_precision_shapes("uint x = a / b * c;", "V.sol")[0]
    d = issue.to_dict()
    assert set(d) == {"shape", "file", "line", "snippet", "rationale"}
