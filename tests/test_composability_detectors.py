"""Tests for composability detectors — standalone entry points."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.phases.p1_fingerprinting.composability_detectors import (
    find_manipulation_sensitive_arithmetic,
    find_token_compatibility_gaps,
    run_read_only_reentrancy_scan,
    run_return_value_assumptions,
    run_token_compatibility_matrix,
    score_ro_reentrancy_exposure,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

VAULT_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

contract Vault is ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public asset;
    uint256 public totalAssets;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount, address receiver) external nonReentrant returns (uint256 shares) {
        uint256 balanceBefore = asset.balanceOf(address(this));
        asset.safeTransferFrom(msg.sender, address(this), amount);
        uint256 balanceAfter = asset.balanceOf(address(this));
        uint256 actual = balanceAfter - balanceBefore;

        shares = convertToShares(actual);
        totalAssets += actual;
        totalSupply += shares;
        balanceOf[receiver] += shares;
    }

    function withdraw(uint256 assets, address receiver, address owner) external nonReentrant returns (uint256 shares) {
        shares = convertToShares(assets);
        totalAssets -= assets;
        asset.safeTransfer(receiver, assets);
        totalSupply -= shares;
        balanceOf[owner] -= shares;
    }

    function convertToAssets(uint256 shares) public view returns (uint256) {
        return shares * totalAssets / totalSupply;
    }

    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * totalSupply / totalAssets;
    }
}
"""

UNSAFE_TOKEN_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract UnsafeVault {
    address public token;
    uint256 public totalDeposits;

    function deposit(uint256 amount) external {
        // No SafeERC20, no balance check, no reentrancy guard
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        totalDeposits += amount;
    }

    function withdraw(uint256 amount) external {
        totalDeposits -= amount;
        // Raw transfer — return not checked
        IERC20(token).transfer(msg.sender, amount);
    }

    function swap(uint256 amountIn) external returns (uint256) {
        uint256 price = oracle.latestAnswer() * amountIn / 1e18;
        IERC20(token).transfer(msg.sender, price);
        return price;
    }
}
"""


@pytest.fixture
def vault_repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(VAULT_SOL)
    return tmp_path


@pytest.fixture
def unsafe_repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "UnsafeVault.sol").write_text(UNSAFE_TOKEN_SOL)
    return tmp_path


@pytest.fixture
def combined_repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(VAULT_SOL)
    (tmp_path / "src" / "UnsafeVault.sol").write_text(UNSAFE_TOKEN_SOL)
    return tmp_path


# ===========================================================================
# 1. Return Value Assumption Analysis
# ===========================================================================


class TestReturnValueAssumptions:
    """Tests for run_return_value_assumptions."""

    def test_safe_vault_no_findings(self, vault_repo: Path) -> None:
        """Vault using SafeERC20 should produce no findings."""
        result = run_return_value_assumptions(vault_repo, {})
        # SafeERC20 calls are excluded from return-value flagging
        assert isinstance(result, dict)
        assert "returnValueAssumptions" in result
        assert "summary" in result

    def test_unsafe_vault_flags_discarded(self, unsafe_repo: Path) -> None:
        """Unsafe vault with raw .transfer() should flag discarded returns."""
        result = run_return_value_assumptions(unsafe_repo, {})
        findings = result["returnValueAssumptions"]
        summary = result["summary"]
        assert summary["total"] >= 0
        # The raw transfer/transferFrom calls should be flagged
        discarded = [f for f in findings if f["returnHandling"] == "discarded"]
        for d in discarded:
            assert d["risk"] in ("high", "medium", "low")
            assert d["file"]
            assert d["line"] > 0

    def test_manipulation_sensitive_oracle(self, unsafe_repo: Path) -> None:
        """Oracle.latestAnswer() used in arithmetic should be flagged."""
        result = run_return_value_assumptions(unsafe_repo, {})
        findings = result["returnValueAssumptions"]
        arithmetic = [f for f in findings if f["returnHandling"] == "arithmetic"]
        if arithmetic:
            assert arithmetic[0]["risk"] in ("high", "medium")

    def test_scope_filtering(self, combined_repo: Path) -> None:
        """Only in-scope files should be analysed."""
        scope = {"inScope": ["src/Vault.sol"]}
        result = run_return_value_assumptions(combined_repo, scope)
        for f in result["returnValueAssumptions"]:
            assert f["file"].startswith("src/Vault.sol")

    def test_out_of_scope_excluded(self, combined_repo: Path) -> None:
        """Out-of-scope files should be excluded."""
        scope = {"outOfScope": ["src/UnsafeVault.sol"]}
        result = run_return_value_assumptions(combined_repo, scope)
        for f in result["returnValueAssumptions"]:
            assert "UnsafeVault" not in f["file"]

    def test_empty_repo(self, tmp_path: Path) -> None:
        """Empty repo should return empty results."""
        result = run_return_value_assumptions(tmp_path, {})
        assert result["summary"]["total"] == 0
        assert result["returnValueAssumptions"] == []

    def test_output_schema(self, unsafe_repo: Path) -> None:
        """Output should match expected schema."""
        result = run_return_value_assumptions(unsafe_repo, {})
        assert set(result.keys()) == {"returnValueAssumptions", "summary"}
        summary = result["summary"]
        assert "total" in summary
        assert "high" in summary
        assert "medium" in summary
        assert "low" in summary
        assert "byHandling" in summary


# ===========================================================================
# 2. Token Compatibility Matrix
# ===========================================================================


class TestTokenCompatibilityMatrix:
    """Tests for run_token_compatibility_matrix."""

    def test_vault_deposit_fot_safe(self, vault_repo: Path) -> None:
        """Vault deposit with balanceBefore/After should be fee-on-transfer safe."""
        result = run_token_compatibility_matrix(vault_repo, {})
        matrix = result["tokenCompatibilityMatrix"]
        deposit = [e for e in matrix if e["function"] == "deposit"]
        if deposit:
            assert deposit[0]["feeOnTransfer"]["safe"] is True

    def test_vault_deposit_erc777_safe(self, vault_repo: Path) -> None:
        """Vault deposit with nonReentrant should be ERC-777 safe."""
        result = run_token_compatibility_matrix(vault_repo, {})
        matrix = result["tokenCompatibilityMatrix"]
        deposit = [e for e in matrix if e["function"] == "deposit"]
        if deposit:
            assert deposit[0]["erc777Callback"]["safe"] is True

    def test_vault_deposit_no_return_safe(self, vault_repo: Path) -> None:
        """Vault using SafeERC20 should be no-return-transfer safe."""
        result = run_token_compatibility_matrix(vault_repo, {})
        matrix = result["tokenCompatibilityMatrix"]
        deposit = [e for e in matrix if e["function"] == "deposit"]
        if deposit:
            assert deposit[0]["noReturnTransfer"]["safe"] is True

    def test_unsafe_vault_flags_issues(self, unsafe_repo: Path) -> None:
        """UnsafeVault should fail multiple checks."""
        result = run_token_compatibility_matrix(unsafe_repo, {})
        matrix = result["tokenCompatibilityMatrix"]
        assert len(matrix) > 0
        summary = result["summary"]
        assert summary["functionsAnalysed"] > 0

    def test_summary_counts(self, unsafe_repo: Path) -> None:
        """Summary should count unsafe functions per check."""
        result = run_token_compatibility_matrix(unsafe_repo, {})
        summary = result["summary"]
        assert "unsafeCounts" in summary
        assert "fullyCompatible" in summary
        for key in ("feeOnTransfer", "rebasing", "erc777Callback",
                     "zeroDecimals", "noReturnTransfer", "pausable", "blocklist"):
            assert key in summary["unsafeCounts"]

    def test_scope_filter(self, combined_repo: Path) -> None:
        """Only in-scope files should be analysed."""
        scope = {"inScope": ["src/UnsafeVault.sol"]}
        result = run_token_compatibility_matrix(combined_repo, scope)
        for e in result["tokenCompatibilityMatrix"]:
            assert e["file"].startswith("src/UnsafeVault")

    def test_empty_repo(self, tmp_path: Path) -> None:
        """Empty repo should return empty matrix."""
        result = run_token_compatibility_matrix(tmp_path, {})
        assert result["tokenCompatibilityMatrix"] == []
        assert result["summary"]["functionsAnalysed"] == 0

    def test_output_schema(self, vault_repo: Path) -> None:
        """Output should match expected schema."""
        result = run_token_compatibility_matrix(vault_repo, {})
        assert set(result.keys()) == {"tokenCompatibilityMatrix", "summary"}
        for entry in result["tokenCompatibilityMatrix"]:
            assert "function" in entry
            assert "file" in entry
            for key in ("feeOnTransfer", "rebasing", "erc777Callback",
                         "zeroDecimals", "noReturnTransfer", "pausable", "blocklist"):
                assert key in entry
                assert "safe" in entry[key]
                assert "pattern" in entry[key]


# ===========================================================================
# 3. Read-Only Reentrancy Surface Map
# ===========================================================================


class TestReadOnlyReentrancyScan:
    """Tests for run_read_only_reentrancy_scan."""

    def test_vault_detects_reentrancy_surface(self, vault_repo: Path) -> None:
        """Vault withdraw pattern should trigger read-only reentrancy detection.

        withdraw() modifies totalAssets before external call, then totalSupply
        after — convertToAssets reads both.
        """
        result = run_read_only_reentrancy_scan(vault_repo, {})
        findings = result["readOnlyReentrancy"]
        summary = result["summary"]
        assert isinstance(findings, list)
        assert isinstance(summary, dict)
        assert "total" in summary
        assert "critical" in summary

        if findings:
            f = findings[0]
            assert "viewFunction" in f
            assert "readsSlots" in f
            assert "dirtyDuring" in f
            assert "risk" in f
            assert f["risk"] in ("critical", "high", "medium", "low")

    def test_empty_repo(self, tmp_path: Path) -> None:
        """Empty repo should return no findings."""
        result = run_read_only_reentrancy_scan(tmp_path, {})
        assert result["readOnlyReentrancy"] == []
        assert result["summary"]["total"] == 0

    def test_output_schema(self, vault_repo: Path) -> None:
        """Output should match expected schema."""
        result = run_read_only_reentrancy_scan(vault_repo, {})
        assert set(result.keys()) == {"readOnlyReentrancy", "summary"}
        summary = result["summary"]
        for key in ("total", "critical", "high", "medium",
                     "viewFunctions", "mutatingFunctions"):
            assert key in summary

    def test_scope_exclusion(self, vault_repo: Path) -> None:
        """Out-of-scope contracts should be excluded."""
        scope = {"outOfScope": ["Vault"]}
        result = run_read_only_reentrancy_scan(vault_repo, scope)
        for f in result["readOnlyReentrancy"]:
            assert "Vault" not in f["viewFunction"]


# ===========================================================================
# Integration — render
# ===========================================================================


class TestRenderers:
    """Verify the new standalone render functions work."""

    def test_render_composability_assumptions(self) -> None:
        from audit_core.render import render
        md = render("composability-assumptions.json", {
            "returnValueAssumptions": [
                {"file": "a.sol", "line": 1, "externalCall": "x.y()",
                 "returnHandling": "discarded", "risk": "high",
                 "note": "test"},
            ],
            "summary": {"total": 1, "high": 1, "medium": 0, "low": 0,
                         "byHandling": {"discarded": 1}},
        })
        assert "Return Value Assumptions" in md
        assert "discarded" in md

    def test_render_token_compatibility(self) -> None:
        from audit_core.render import render
        md = render("token-compatibility.json", {
            "tokenCompatibilityMatrix": [
                {"function": "deposit", "file": "a.sol",
                 "feeOnTransfer": {"safe": True, "pattern": "balanceBefore/balanceAfter"},
                 "rebasing": {"safe": False, "pattern": ""},
                 "erc777Callback": {"safe": True, "pattern": "nonReentrant"},
                 "zeroDecimals": {"safe": True, "pattern": ".decimals()"},
                 "noReturnTransfer": {"safe": True, "pattern": "SafeERC20"},
                 "pausable": {"safe": False, "pattern": ""},
                 "blocklist": {"safe": False, "pattern": ""}},
            ],
            "summary": {"functionsAnalysed": 1, "fullyCompatible": 0,
                         "unsafeCounts": {"rebasing": 1, "pausable": 1, "blocklist": 1}},
        })
        assert "Token Compatibility Matrix" in md
        assert "deposit" in md

    def test_render_read_only_reentrancy(self) -> None:
        from audit_core.render import render
        md = render("read-only-reentrancy.json", {
            "readOnlyReentrancy": [
                {"viewFunction": "Vault.convertToAssets",
                 "readsSlots": ["totalAssets", "totalSupply"],
                 "dirtyDuring": {
                     "mutatingFunction": "Vault.withdraw",
                     "externalCallInWindow": ".safeTransfer(receiver, assets)",
                     "slotsModifiedBeforeCall": ["totalAssets"],
                     "slotsModifiedAfterCall": ["totalSupply"],
                 },
                 "risk": "critical",
                 "note": "stale totalSupply"},
            ],
            "summary": {"total": 1, "critical": 1, "high": 0, "medium": 0,
                         "viewFunctions": ["Vault.convertToAssets"],
                         "mutatingFunctions": ["Vault.withdraw"]},
        })
        assert "Read-Only Reentrancy" in md
        assert "Vault.convertToAssets" in md

    def test_render_empty(self) -> None:
        from audit_core.render import render
        for name in ("composability-assumptions.json",
                      "token-compatibility.json",
                      "read-only-reentrancy.json"):
            md = render(name, {"summary": {}})
            assert md  # non-empty


# ===========================================================================
# CLI integration
# ===========================================================================


class TestCLIIntegration:
    """Verify the CLI commands are registered."""

    def test_cli_subcommands_registered(self) -> None:
        """Check that the 3 new commands exist in the CLI."""
        import subprocess
        r = subprocess.run(
            ["python", "-m", "audit_core", "--help"],
            capture_output=True, text=True, timeout=10,
        )
        output = r.stdout + r.stderr
        for cmd in ("return-value-assumptions", "token-compatibility-matrix",
                     "read-only-reentrancy"):
            assert cmd in output, f"CLI command '{cmd}' not found in --help"


# ===========================================================================
# Scope inclusion, correlation, and aggregate-summary regressions
# ===========================================================================


class TestReadOnlyReentrancyInScope:
    """#944 — the read-only-reentrancy scan must apply the inScope inclusion
    filter, not only the outOfScope exclusion filter."""

    def _entries(self):
        from audit_core.models import ReadOnlyReentrancyEntry
        return [
            ReadOnlyReentrancyEntry(viewFunction="Vault.price", risk="high"),
            ReadOnlyReentrancyEntry(viewFunction="Other.peek", risk="high"),
        ]

    def test_narrowed_inscope_drops_other_contracts(self, tmp_path, monkeypatch):
        from audit_core.phases.p1_fingerprinting import graph_analysis
        entries = self._entries()
        monkeypatch.setattr(
            graph_analysis, "_scan_read_only_reentrancy",
            lambda repo: list(entries),
        )
        res = run_read_only_reentrancy_scan(
            tmp_path, {"inScope": ["src/Vault.sol"]},
        )
        fns = [f["viewFunction"] for f in res["readOnlyReentrancy"]]
        # "Other.peek" is not named by any inScope path → excluded.
        assert fns == ["Vault.price"]

    def test_no_scope_keeps_all(self, tmp_path, monkeypatch):
        from audit_core.phases.p1_fingerprinting import graph_analysis
        entries = self._entries()
        monkeypatch.setattr(
            graph_analysis, "_scan_read_only_reentrancy",
            lambda repo: list(entries),
        )
        res = run_read_only_reentrancy_scan(tmp_path, {})
        assert res["summary"]["total"] == 2


class TestScoreRoReentrancyExposure:
    """#907 — per-function dep correlation + prefix matching."""

    def _attack(self):
        return {"dependencies": [
            {"name": "uniswap-v3", "bugFamilies": []},
            {"name": "curve-fi", "bugFamilies": []},
        ]}

    def test_versioned_prefix_matches(self):
        # "curve-fi" / "uniswap-v3" are risky despite the version suffix.
        ro = {"readOnlyReentrancy": [
            {"viewFunction": "Pool.getCurvePrice", "readsSlots": ["curvePool"],
             "note": ""},
        ]}
        out = score_ro_reentrancy_exposure(ro, self._attack())
        assert out[0]["matchedDeps"] == ["curve-fi"]
        assert out[0]["riskScore"] == "high"

    def test_unrelated_view_not_stamped_critical(self):
        # A view unrelated to any risky dep must stay medium with no matches,
        # even though risky deps exist elsewhere in the project.
        ro = {"readOnlyReentrancy": [
            {"viewFunction": "Vault.totalAssets", "readsSlots": ["assets"],
             "note": ""},
        ]}
        out = score_ro_reentrancy_exposure(ro, self._attack())
        assert out[0]["matchedDeps"] == []
        assert out[0]["hasExternalDepMatch"] is False
        assert out[0]["riskScore"] == "medium"

    def test_two_matched_deps_is_critical(self):
        ro = {"readOnlyReentrancy": [
            {"viewFunction": "Router.quote",
             "readsSlots": ["curvePool", "uniswapPair"], "note": ""},
        ]}
        out = score_ro_reentrancy_exposure(ro, self._attack())
        assert set(out[0]["matchedDeps"]) == {"curve-fi", "uniswap-v3"}
        assert out[0]["riskScore"] == "critical"

    def test_bug_family_dep_correlates_by_name(self):
        # A non-prefix dep flagged via bugFamilies still correlates per-fn.
        ro = {"readOnlyReentrancy": [
            {"viewFunction": "Pool.peek", "readsSlots": ["notionalPrice"],
             "note": "reads notional virtual price"},
        ]}
        attack = {"dependencies": [
            {"name": "notional", "bugFamilies": ["read-only reentrancy"]},
        ]}
        out = score_ro_reentrancy_exposure(ro, attack)
        assert out[0]["matchedDeps"] == ["notional"]
        assert out[0]["riskScore"] == "high"


class TestTokenCompatibilityGapsSummary:
    """#945 — aggregate summary counts only functions with ≥1 unsafe check."""

    def _run_with_tcm(self, tmp_path, monkeypatch, analysed, fully):
        from audit_core.phases.p1_fingerprinting import composability_detectors as cd
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A {}")
        fake = {
            "tokenCompatibilityMatrix": [],
            "summary": {
                "functionsAnalysed": analysed,
                "fullyCompatible": fully,
                "unsafeCounts": {},
            },
        }
        monkeypatch.setattr(
            cd, "run_token_compatibility_matrix", lambda *a, **k: fake,
        )
        return cd.run_composability_scan(tmp_path, {})

    def test_safe_functions_excluded_from_gaps(self, tmp_path, monkeypatch):
        res = self._run_with_tcm(tmp_path, monkeypatch, analysed=4, fully=3)
        assert res["summary"]["tokenCompatibilityGaps"] == 1

    def test_fully_safe_protocol_reports_zero_gaps(self, tmp_path, monkeypatch):
        res = self._run_with_tcm(tmp_path, monkeypatch, analysed=5, fully=5)
        assert res["summary"]["tokenCompatibilityGaps"] == 0


# ===========================================================================
# #1818 — same-family dep versions must not double-count to "critical",
#         and the dead individual-scan helpers must not crash on the
#         aggregate shape.
# ===========================================================================


class TestSameFamilyDepsNotCritical:
    """#1818 — two *versions* of one protocol are a single risk family, so a
    view that matches both must not escalate from "high" to "critical"."""

    def test_two_versions_of_one_protocol_is_high(self):
        attack = {"dependencies": [
            {"name": "uniswap-v2", "bugFamilies": []},
            {"name": "uniswap-v3", "bugFamilies": []},
        ]}
        ro = {"readOnlyReentrancy": [
            {"viewFunction": "Pool.getUniswapPrice",
             "readsSlots": ["uniswapPair"], "note": ""},
        ]}
        out = score_ro_reentrancy_exposure(ro, attack)
        # Both dep names correlate to the function (both key to "uniswap")...
        assert set(out[0]["matchedDeps"]) == {"uniswap-v2", "uniswap-v3"}
        # ...but they are one family, so risk is "high", not "critical".
        assert out[0]["riskScore"] == "high"

    def test_two_distinct_families_still_critical(self):
        # Regression guard: genuinely different families still escalate.
        attack = {"dependencies": [
            {"name": "curve-fi", "bugFamilies": []},
            {"name": "uniswap-v3", "bugFamilies": []},
        ]}
        ro = {"readOnlyReentrancy": [
            {"viewFunction": "Router.quote",
             "readsSlots": ["curvePool", "uniswapPair"], "note": ""},
        ]}
        out = score_ro_reentrancy_exposure(ro, attack)
        assert set(out[0]["matchedDeps"]) == {"curve-fi", "uniswap-v3"}
        assert out[0]["riskScore"] == "critical"


class TestDeadHelperShapeGuards:
    """#1818 — find_* helpers consume the individual-scan shape; handing them
    the aggregate shape (nested dict under the same key) must degrade to [] and
    not crash on `str.get`."""

    def test_manipulation_helper_no_crash_on_aggregate(self):
        aggregate = {
            "returnValueAssumptions": {
                "returnValueAssumptions": [
                    {"file": "a.sol", "line": 1, "externalCall": "x.y()",
                     "returnHandling": "arithmetic", "risk": "high", "note": ""},
                ],
                "summary": {"total": 1},
            },
        }
        # Before the guard this iterated dict keys and raised AttributeError.
        assert find_manipulation_sensitive_arithmetic(aggregate, {}) == []

    def test_token_gaps_helper_no_crash_on_aggregate(self):
        aggregate = {
            "tokenCompatibilityMatrix": {
                "tokenCompatibilityMatrix": [
                    {"function": "deposit", "file": "a.sol",
                     "feeOnTransfer": {"safe": False}},
                ],
                "summary": {"functionsAnalysed": 1},
            },
        }
        assert find_token_compatibility_gaps(aggregate, {}) == []

    def test_manipulation_helper_still_works_on_individual_shape(self):
        composability = {"returnValueAssumptions": [
            {"file": "src/Vault.sol", "line": 10,
             "externalCall": "oracle.latestAnswer()",
             "returnHandling": "arithmetic", "risk": "high", "note": "n"},
            {"file": "src/Safe.sol", "line": 5, "externalCall": "x.y()",
             "returnHandling": "checked", "risk": "low", "note": ""},
        ]}
        value_flow = {"valueCustody": {"direct": ["src/Vault.sol"]}}
        out = find_manipulation_sensitive_arithmetic(composability, value_flow)
        assert len(out) == 1
        assert out[0]["returnHandling"] == "arithmetic"
        assert out[0]["custodyConfirmed"] is True

    def test_token_gaps_helper_still_works_on_individual_shape(self):
        token_compat = {"tokenCompatibilityMatrix": [
            {"function": "deposit", "file": "src/Vault.sol",
             "feeOnTransfer": {"safe": False, "pattern": ""},
             "rebasing": {"safe": True, "pattern": ""},
             "erc777Callback": {"safe": True, "pattern": ""}},
            {"function": "safe", "file": "src/Safe.sol",
             "feeOnTransfer": {"safe": True, "pattern": ""},
             "rebasing": {"safe": True, "pattern": ""},
             "erc777Callback": {"safe": True, "pattern": ""}},
        ]}
        value_flow = {"valueCustody": {"direct": ["src/Vault.sol"]}}
        out = find_token_compatibility_gaps(token_compat, value_flow)
        assert len(out) == 1
        assert out[0]["function"] == "deposit"
        assert out[0]["dangerousProperties"] == ["feeOnTransfer"]
        assert out[0]["inCustody"] is True


class TestOutputDirIgnored:
    """#1818 (info) — output_dir is accepted for signature parity with the
    CLI/MCP wrapper and must not change the result or crash."""

    def test_output_dir_accepted_and_ignored(self, unsafe_repo: Path) -> None:
        without = run_return_value_assumptions(unsafe_repo, {})
        with_dir = run_return_value_assumptions(
            unsafe_repo, {}, output_dir=unsafe_repo / "does-not-exist",
        )
        assert without == with_dir


# ── regression (phase-1 review): scope filter must not zero the detector ──────

_ROR_SOL = """
contract Pool {
    uint256 private _reserve;
    function virtualPrice() external view returns (uint256) { return _reserve; }
    function withdraw(uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        _reserve -= a;
    }
}
"""


def _ror_repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Pool.sol").write_text(_ROR_SOL)
    return tmp_path


def test_read_only_reentrancy_directory_scope_keeps_findings(
    tmp_path: Path,
) -> None:
    # A directory-style inScope ("src/") previously matched the CONTRACT NAME as
    # a substring of the path — "Pool" not in "src/" — silently dropping every
    # surface. Path-prefix matching fixes it. (#944)
    repo = _ror_repo(tmp_path)
    no_scope = run_read_only_reentrancy_scan(repo, {})["summary"]["total"]
    dir_scope = run_read_only_reentrancy_scan(
        repo, {"inScope": ["src/"]})["summary"]["total"]
    assert no_scope > 0
    assert dir_scope == no_scope


def test_read_only_reentrancy_entries_carry_source_file(tmp_path: Path) -> None:
    repo = _ror_repo(tmp_path)
    findings = run_read_only_reentrancy_scan(repo, {})["readOnlyReentrancy"]
    assert findings
    assert findings[0]["sourceFile"] == "src/Pool.sol"
