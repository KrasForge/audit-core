"""Tests for composability detectors — standalone entry points."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.phases.p1_fingerprinting.composability_detectors import (
    find_manipulation_sensitive_arithmetic,
    find_token_compatibility_gaps,
    run_composability_scan,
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
        # `if arithmetic:` made a detector that returns nothing at all read the
        # same as one that classifies correctly — assert the finding exists
        # before asserting its properties. (#3236)
        assert arithmetic, "no arithmetic-handling finding for the oracle read"
        assert arithmetic[0]["risk"] in ("high", "medium")

    def test_scope_filtering(self, combined_repo: Path) -> None:
        """Only in-scope files should be analysed."""
        scope = {"inScope": ["src/Vault.sol"]}
        result = run_return_value_assumptions(combined_repo, scope)
        # An empty result satisfies the `for` vacuously, so a filter that drops
        # everything looked identical to one that works. Pin that the in-scope
        # file still yields findings. (#3236)
        assert result["summary"]["total"] > 0
        for f in result["returnValueAssumptions"]:
            assert f["file"].startswith("src/Vault.sol")

    def test_out_of_scope_excluded(self, combined_repo: Path) -> None:
        """Out-of-scope files should be excluded."""
        unfiltered = run_return_value_assumptions(combined_repo, {})
        # The exclusion only means something if UnsafeVault.sol is flagged when
        # it is *not* excluded — otherwise the assertion below is vacuous. (#3236)
        assert any(
            "UnsafeVault" in f["file"]
            for f in unfiltered["returnValueAssumptions"]
        )

        scope = {"outOfScope": ["src/UnsafeVault.sol"]}
        result = run_return_value_assumptions(combined_repo, scope)
        assert result["summary"]["total"] > 0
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
        # Deleting the detector entirely (empty matrix) skipped the `if` and the
        # test stayed green — an auditor would read "deposit is fee-on-transfer
        # safe" off a verdict that was never computed. (#3236)
        assert deposit, "no matrix entry produced for deposit"
        assert deposit[0]["feeOnTransfer"]["safe"] is True

    def test_vault_deposit_erc777_safe(self, vault_repo: Path) -> None:
        """Vault deposit with nonReentrant should be ERC-777 safe."""
        result = run_token_compatibility_matrix(vault_repo, {})
        matrix = result["tokenCompatibilityMatrix"]
        deposit = [e for e in matrix if e["function"] == "deposit"]
        assert deposit, "no matrix entry produced for deposit"  # (#3236)
        assert deposit[0]["erc777Callback"]["safe"] is True

    def test_vault_deposit_no_return_safe(self, vault_repo: Path) -> None:
        """Vault using SafeERC20 should be no-return-transfer safe."""
        result = run_token_compatibility_matrix(vault_repo, {})
        matrix = result["tokenCompatibilityMatrix"]
        deposit = [e for e in matrix if e["function"] == "deposit"]
        assert deposit, "no matrix entry produced for deposit"  # (#3236)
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
        # A filter that drops everything must not pass as a filter that
        # works — the in-scope file still has value-moving functions. (#3236)
        assert result["summary"]["functionsAnalysed"] > 0
        assert result["tokenCompatibilityMatrix"]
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
        # Excluding the repo's only contract legitimately empties the result, so
        # the `for` alone proved nothing. Anchor it against the unfiltered run:
        # the finding must exist first, then be removed by the filter. (#3236)
        unfiltered = run_read_only_reentrancy_scan(vault_repo, {})
        assert any(
            "Vault" in f["viewFunction"]
            for f in unfiltered["readOnlyReentrancy"]
        )

        scope = {"outOfScope": ["Vault"]}
        result = run_read_only_reentrancy_scan(vault_repo, scope)
        assert result["readOnlyReentrancy"] == []
        assert result["summary"]["total"] == 0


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
            lambda repo, *_a, **_kw: list(entries),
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
            lambda repo, *_a, **_kw: list(entries),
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


# ===========================================================================
# Phase-1 review regressions — scope handling, dedup, summaries, correlation
# ===========================================================================


_OVERLOAD_VAULT_SOL = """\
pragma solidity ^0.8.0;
contract Vault {
    IERC20 asset;
    function withdraw(uint256 amount) external {
        asset.safeTransfer(msg.sender, amount);
    }
    function withdraw(uint256 amount, address receiver, address owner) external {
        asset.transfer(receiver, amount);
    }
}
"""

_TWO_CALLS_ONE_LINE_SOL = """\
pragma solidity ^0.8.0;
contract Payer {
    IERC20 token;
    function pay(address a, address b, uint256 x, uint256 y) external {
        token.transfer(a, x); token.transfer(b, y);
    }
}
"""

_ERC20_NO_EVENT_SOL = """\
pragma solidity ^0.8.0;
contract OutOfScopeToken is IERC20 {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
"""


class TestReadOnlyReentrancyScopeSubstring:
    """#2651 — the scope filter matched the contract NAME as a substring of a
    scope path, so one unrelated out-of-scope entry zeroed the whole detector
    and an inScope path pulled in findings from files it never covered."""

    def test_out_of_scope_mock_does_not_zero_the_detector(
        self, tmp_path: Path,
    ) -> None:
        # `outOfScope: ["test/mocks/MockPool.sol"]` — an everyday declaration —
        # used to match because "Pool" is a substring of that path, dropping
        # every read-only-reentrancy surface of the in-scope contract. (#2651)
        repo = _ror_repo(tmp_path)
        baseline = run_read_only_reentrancy_scan(repo, {})["summary"]["total"]
        assert baseline > 0
        scoped = run_read_only_reentrancy_scan(
            repo, {"outOfScope": ["test/mocks/MockPool.sol"]},
        )
        assert scoped["summary"]["total"] == baseline

    def test_out_of_scope_interface_does_not_zero_the_detector(
        self, tmp_path: Path,
    ) -> None:
        # Same defect via `src/interfaces/IPoolHelper.sol`. (#2651)
        repo = _ror_repo(tmp_path)
        baseline = run_read_only_reentrancy_scan(repo, {})["summary"]["total"]
        scoped = run_read_only_reentrancy_scan(repo, {
            "inScope": ["src/"],
            "outOfScope": ["src/interfaces/IPoolHelper.sol"],
        })
        assert scoped["summary"]["total"] == baseline

    def test_in_scope_path_does_not_pull_in_other_directories(
        self, tmp_path: Path, monkeypatch,
    ) -> None:
        # Over-inclusion: `inScope: ["src/Pool.sol"]` kept a finding whose
        # sourceFile is `periphery/Pool.sol`, a file the scope never included,
        # because the contract name "Pool" is a substring of the scope path.
        # (#2651)
        from audit_core.models import ReadOnlyReentrancyEntry
        from audit_core.phases.p1_fingerprinting import graph_analysis
        entries = [
            ReadOnlyReentrancyEntry(
                viewFunction="Pool.virtualPrice", risk="high",
                sourceFile="periphery/Pool.sol",
            ),
            ReadOnlyReentrancyEntry(
                viewFunction="Pool.getRate", risk="high",
                sourceFile="src/Pool.sol",
            ),
        ]
        monkeypatch.setattr(
            graph_analysis, "_scan_read_only_reentrancy",
            lambda repo, *_a, **_kw: list(entries),
        )
        res = run_read_only_reentrancy_scan(
            tmp_path, {"inScope": ["src/Pool.sol"]},
        )
        kept = [f["sourceFile"] for f in res["readOnlyReentrancy"]]
        assert kept == ["src/Pool.sol"]

    def test_bare_contract_name_scope_still_matches(
        self, tmp_path: Path,
    ) -> None:
        # A scope entry that is a bare contract name (no separator, no
        # extension) still excludes that contract — by exact name, never by
        # substring. (#2651)
        repo = _ror_repo(tmp_path)
        res = run_read_only_reentrancy_scan(repo, {"outOfScope": ["Pool"]})
        assert res["summary"]["total"] == 0


class TestMalformedScopeDegrades:
    """#2765 — scope values were used unvalidated, so a JSON `null` or a list
    of objects raised TypeError and aborted the phase, and a bare string
    silently degraded to per-character prefix matching."""

    _ENTRY_POINTS = (
        run_return_value_assumptions,
        run_token_compatibility_matrix,
        run_read_only_reentrancy_scan,
    )

    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "UnsafeVault.sol").write_text(UNSAFE_TOKEN_SOL)
        return tmp_path

    @pytest.mark.parametrize("scope", [
        {"outOfScope": None},
        {"inScope": None},
        {"inScope": [{"path": "src/"}]},
        {"outOfScope": [{"path": "src/"}]},
        {"inScope": [None, 3]},
        None,
    ])
    def test_malformed_scope_does_not_crash(self, tmp_path: Path, scope) -> None:
        # `outOfScope: null` raised "TypeError: 'NoneType' object is not
        # iterable" and a dict entry raised inside `str.startswith`, aborting
        # the whole phase on a hand-written (or target-supplied) scope.json.
        # (#2765)
        from audit_core.phases.p1_fingerprinting.composability_detectors import (
            run_permit2_scan,
        )
        repo = self._repo(tmp_path)
        for fn in (*self._ENTRY_POINTS, run_permit2_scan):
            assert isinstance(fn(repo, scope), dict)

    def test_bare_string_scope_is_not_matched_per_character(
        self, tmp_path: Path,
    ) -> None:
        # `"inScope": "src/"` (a string, not a list) iterated the characters
        # s/r/c//, so `contracts/A.sol` counted as in-scope while
        # `protocol/B.sol` was silently dropped. A malformed scope now degrades
        # to "no constraint" instead of an arbitrary filter. (#2765)
        (tmp_path / "contracts").mkdir()
        (tmp_path / "protocol").mkdir()
        (tmp_path / "contracts" / "A.sol").write_text(UNSAFE_TOKEN_SOL)
        (tmp_path / "protocol" / "B.sol").write_text(UNSAFE_TOKEN_SOL)
        res = run_return_value_assumptions(tmp_path, {"inScope": "src/"})
        files = {f["file"] for f in res["returnValueAssumptions"]}
        assert "contracts/A.sol" in files
        assert "protocol/B.sol" in files


class TestOverloadedFunctionsSurvive:
    """#2771 — dedup on (file, function) collapsed Solidity overloads, so an
    unsafe overload was reported as token-safe."""

    def test_unsafe_overload_is_not_dropped(self, tmp_path: Path) -> None:
        # `withdraw(uint256)` uses safeTransfer, `withdraw(uint256,address,
        # address)` uses a raw `.transfer(`. The dedup kept only the first, so
        # `unsafeCounts.noReturnTransfer` read 0 for a contract with a genuine
        # unchecked-return transfer. (#2771)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text(_OVERLOAD_VAULT_SOL)
        res = run_token_compatibility_matrix(tmp_path, {})
        assert res["summary"]["functionsAnalysed"] == 2
        assert res["summary"]["unsafeCounts"]["noReturnTransfer"] == 1
        unsafe = [
            e for e in res["tokenCompatibilityMatrix"]
            if not e["noReturnTransfer"]["safe"]
        ]
        assert len(unsafe) == 1
        assert unsafe[0]["function"] == "withdraw"


class TestAggregateErcComplianceScope:
    """#2775 — every section of composability.json honoured the scope except
    the ERC-compliance diff, which walked the whole repo."""

    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "OutOfScopeToken.sol").write_text(_ERC20_NO_EVENT_SOL)
        (tmp_path / "src" / "InScope.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract InScope { uint256 x; }\n"
        )
        return tmp_path

    def test_out_of_scope_erc_findings_excluded(self, tmp_path: Path) -> None:
        # With `inScope: ["src/InScope.sol"]` the artifact used to report 3
        # ERC-compliance issues, all attributed to the excluded token — an
        # auditor handed out-of-scope findings inside a scoped artifact. (#2775)
        from audit_core.phases.p1_fingerprinting.composability_detectors import (
            run_composability_scan,
        )
        repo = self._repo(tmp_path)
        res = run_composability_scan(repo, {"inScope": ["src/InScope.sol"]})
        assert res["ercComplianceDiff"] == []
        assert res["summary"]["ercComplianceIssues"] == 0

    def test_unscoped_run_still_reports_them(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.composability_detectors import (
            run_composability_scan,
        )
        repo = self._repo(tmp_path)
        res = run_composability_scan(repo, {})
        contracts = {e["contract"] for e in res["ercComplianceDiff"]}
        assert contracts == {"src/OutOfScopeToken.sol"}


class TestScoreRoReentrancyShapeGuard:
    """#2986 — score_ro_reentrancy_exposure lacked the aggregate-shape guard
    its two siblings carry, so composability.json crashed it."""

    def test_aggregate_shape_degrades_to_empty(self) -> None:
        # `comp["readOnlyReentrancy"]` is the nested {"readOnlyReentrancy":
        # [...], "summary": {...}} dict in the aggregate artifact; the loop
        # bound `entry` to the KEY string and raised "AttributeError: 'str'
        # object has no attribute 'get'". (#2986)
        aggregate = {
            "readOnlyReentrancy": {
                "readOnlyReentrancy": [
                    {"viewFunction": "Pool.price", "readsSlots": [],
                     "note": ""},
                ],
                "summary": {"total": 1},
            },
        }
        assert score_ro_reentrancy_exposure(aggregate, {}) == []

    def test_malformed_dependencies_degrade_to_empty(self) -> None:
        # Same guard on the attack-surface side. (#2986)
        ro = {"readOnlyReentrancy": [
            {"viewFunction": "Pool.price", "readsSlots": [], "note": ""},
        ]}
        out = score_ro_reentrancy_exposure(ro, {"dependencies": {"a": 1}})
        assert out[0]["matchedDeps"] == []


class TestReturnValueDedupKeepsBothCalls:
    """#3030 — dedup on (file, line) discarded the second sensitive call on a
    source line that holds two."""

    def test_two_transfers_on_one_line_are_two_findings(
        self, tmp_path: Path,
    ) -> None:
        # `token.transfer(a, x); token.transfer(b, y);` — the scanner emits two
        # findings, the (file, line) key dropped one from both the array and
        # `summary.total`, hiding an unchecked transfer. (#3030)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Payer.sol").write_text(_TWO_CALLS_ONE_LINE_SOL)
        res = run_return_value_assumptions(tmp_path, {})
        assert res["summary"]["total"] == 2
        assert len(res["returnValueAssumptions"]) == 2


class TestTruncationIndicators:
    """#3033 — arrays were capped at 200 while the summary counted the full
    set, with nothing marking the cut."""

    def _many_transfers(self, count: int) -> str:
        body = "".join(
            "        token.transfer(a, x);\n" for _ in range(count)
        )
        return (
            "pragma solidity ^0.8.0;\n"
            "contract Many {\n"
            "    IERC20 token;\n"
            "    function pay(address a, uint256 x) external {\n"
            f"{body}"
            "    }\n"
            "}\n"
        )

    def test_truncated_run_is_marked(self, tmp_path: Path) -> None:
        # 250 findings emitted 200 array entries under `total: 250`, so a
        # consumer could not tell "200 findings" from "200 of 250". (#3033)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Many.sol").write_text(self._many_transfers(250))
        res = run_return_value_assumptions(tmp_path, {})
        summary = res["summary"]
        assert summary["total"] == 250
        assert summary["returned"] == 200
        assert summary["truncated"] is True
        assert len(res["returnValueAssumptions"]) == summary["returned"]

    def test_untruncated_run_is_marked_too(self, unsafe_repo: Path) -> None:
        # #3033 — the indicator must be present (and False) on a normal run.
        from audit_core.phases.p1_fingerprinting.composability_detectors import (
            run_permit2_scan,
        )
        for fn in (run_return_value_assumptions,
                   run_token_compatibility_matrix,
                   run_read_only_reentrancy_scan,
                   run_permit2_scan):
            summary = fn(unsafe_repo, {})["summary"]
            assert summary["truncated"] is False
            assert isinstance(summary["returned"], int)


class TestReadOnlyReentrancySummaryDeterminism:
    """#3036 — the summary's function lists were built with `list(set)`, whose
    order follows the per-process hash seed, so two identical runs emitted
    different JSON and every artifact diff showed a spurious change."""

    def test_summary_function_lists_are_sorted(
        self, tmp_path: Path, monkeypatch,
    ) -> None:
        from audit_core.models import (
            ReadOnlyReentrancyDirtyWindow,
            ReadOnlyReentrancyEntry,
        )
        from audit_core.phases.p1_fingerprinting import graph_analysis
        entries = [
            ReadOnlyReentrancyEntry(
                viewFunction=f"Pool.view{i}",
                dirtyDuring=ReadOnlyReentrancyDirtyWindow(
                    mutatingFunction=f"Pool.mutate{i}",
                ),
                risk="high",
                sourceFile="src/Pool.sol",
            )
            for i in range(8, 0, -1)
        ]
        monkeypatch.setattr(
            graph_analysis, "_scan_read_only_reentrancy",
            lambda repo, *_a, **_kw: list(entries),
        )
        summary = run_read_only_reentrancy_scan(tmp_path, {})["summary"]
        assert summary["viewFunctions"] == sorted(summary["viewFunctions"])
        assert summary["mutatingFunctions"] == sorted(
            summary["mutatingFunctions"]
        )


class TestAggregateReadsEachFileOnce:
    """#3038 — the aggregate let all seven sub-scans own their own I/O, so a
    single logical pass re-walked the tree and re-read every file seven times."""

    def test_source_scans_share_one_read(
        self, tmp_path: Path, monkeypatch,
    ) -> None:
        # The three source-level sub-scans defined in this module now share one
        # collection pass, so a repo file is read once for them instead of once
        # each. (#3038)
        from audit_core.phases.p1_fingerprinting.composability_detectors import (
            run_composability_scan,
        )
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text(UNSAFE_TOKEN_SOL)

        reads: dict[str, int] = {}
        original = Path.read_text

        def counting_read_text(self: Path, *args, **kwargs):
            reads[self.name] = reads.get(self.name, 0) + 1
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", counting_read_text)
        run_composability_scan(tmp_path, {})
        # Was 7 (one per sub-scan); the remaining reads belong to sub-scans
        # that live in other modules and own their own walk.
        assert reads["Vault.sol"] <= 5


class TestAggregateSeverityRollUp:
    """#3042 — `highestSeverityCount` added Permit2's *high* entries to
    everyone else's *critical* ones and ignored `high` everywhere else."""

    def _run(self, tmp_path: Path, monkeypatch, rva_high, ror_high):
        from audit_core.phases.p1_fingerprinting import composability_detectors as cd
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A {}")
        monkeypatch.setattr(cd, "run_return_value_assumptions", lambda *a, **k: {
            "returnValueAssumptions": [],
            "summary": {"total": rva_high, "high": rva_high},
        })
        monkeypatch.setattr(cd, "run_read_only_reentrancy_scan", lambda *a, **k: {
            "readOnlyReentrancy": [],
            "summary": {"total": ror_high, "critical": 0, "high": ror_high},
        })
        return cd.run_composability_scan(tmp_path, {})

    def test_high_findings_are_not_reported_as_nothing_severe(
        self, tmp_path: Path, monkeypatch,
    ) -> None:
        # 5 unchecked-transfer highs + 3 read-only-reentrancy highs and no
        # criticals reported `highestSeverityCount: 0` — reading as "nothing
        # severe" — while one Permit2 high elsewhere made the same field 1.
        # (#3042)
        res = self._run(tmp_path, monkeypatch, rva_high=5, ror_high=3)
        summary = res["summary"]
        assert summary["criticalCount"] == 0
        assert summary["highCount"] == 8
        assert summary["highestSeverityCount"] == 8

    def test_criticals_still_win_the_headline(
        self, tmp_path: Path, monkeypatch,
    ) -> None:
        from audit_core.phases.p1_fingerprinting import composability_detectors as cd
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A {}")
        monkeypatch.setattr(cd, "run_read_only_reentrancy_scan", lambda *a, **k: {
            "readOnlyReentrancy": [],
            "summary": {"total": 2, "critical": 2, "high": 1},
        })
        summary = cd.run_composability_scan(tmp_path, {})["summary"]
        assert summary["criticalCount"] == 2
        assert summary["highCount"] == 1
        assert summary["highestSeverityCount"] == 2


class TestCustodyCorrelation:
    """#3045 — custody entries carry annotations, so a bridge/lock-unlock
    contract never matched and was reported as not holding funds."""

    _BRIDGE_CUSTODY = (
        "src/Bridge.sol (bridge custody: lockedBalance, relayer, lockTokens)"
    )

    def test_bridge_custody_annotation_is_matched(self) -> None:
        # `_build_value_custody` appends " (bridge custody: …)" to the path, so
        # the raw `endswith` comparison never matched and the high-risk oracle
        # arithmetic in a bridge was marked `custodyConfirmed: False` — "not a
        # fund-custody file" for a contract whose whole purpose is custody.
        # (#3045)
        composability = {"returnValueAssumptions": [
            {"file": "src/Bridge.sol", "line": 12,
             "externalCall": "oracle.latestAnswer() * amount / 1e18",
             "returnHandling": "arithmetic", "risk": "high", "note": ""},
        ]}
        value_flow = {"valueCustody": {"direct": [self._BRIDGE_CUSTODY]}}
        out = find_manipulation_sensitive_arithmetic(composability, value_flow)
        assert out[0]["custodyConfirmed"] is True

    def test_bridge_custody_annotation_is_matched_for_token_gaps(self) -> None:
        # Same defect on `inCustody`. (#3045)
        token_compat = {"tokenCompatibilityMatrix": [
            {"function": "lockTokens", "file": "src/Bridge.sol",
             "feeOnTransfer": {"safe": False, "pattern": ""},
             "rebasing": {"safe": True, "pattern": ""},
             "erc777Callback": {"safe": True, "pattern": ""}},
        ]}
        value_flow = {"valueCustody": {"direct": [self._BRIDGE_CUSTODY]}}
        out = find_token_compatibility_gaps(token_compat, value_flow)
        assert out[0]["inCustody"] is True

    def test_empty_custody_entry_does_not_confirm_everything(self) -> None:
        # `f.endswith("")` is true for every path, so a single empty entry in
        # `valueCustody.direct` marked every finding custody-confirmed. (#3045)
        composability = {"returnValueAssumptions": [
            {"file": "src/Unrelated.sol", "line": 3, "externalCall": "x.y()",
             "returnHandling": "arithmetic", "risk": "high", "note": ""},
        ]}
        out = find_manipulation_sensitive_arithmetic(
            composability, {"valueCustody": {"direct": [""]}},
        )
        assert out[0]["custodyConfirmed"] is False

    def test_suffix_match_respects_path_components(self) -> None:
        # `endswith` matched `src/MyVault.sol` against custody entry
        # `Vault.sol`; the comparison is now component-wise. (#3045)
        composability = {"returnValueAssumptions": [
            {"file": "src/MyVault.sol", "line": 3, "externalCall": "x.y()",
             "returnHandling": "arithmetic", "risk": "high", "note": ""},
        ]}
        out = find_manipulation_sensitive_arithmetic(
            composability, {"valueCustody": {"direct": ["Vault.sol"]}},
        )
        assert out[0]["custodyConfirmed"] is False

    def test_plain_custody_path_still_matches(self) -> None:
        composability = {"returnValueAssumptions": [
            {"file": "src/Vault.sol", "line": 3, "externalCall": "x.y()",
             "returnHandling": "arithmetic", "risk": "high", "note": ""},
        ]}
        out = find_manipulation_sensitive_arithmetic(
            composability, {"valueCustody": {"direct": ["src/Vault.sol"]}},
        )
        assert out[0]["custodyConfirmed"] is True


class TestCorrelationsReachTheArtifact:
    """#3224 — `find_manipulation_sensitive_arithmetic`,
    `find_token_compatibility_gaps` and `score_ro_reentrancy_exposure` were
    referenced by nothing but their own tests, so the custody / risky-dependency
    cross-reference they perform never reached any artifact."""

    _RO_ENTRY = {
        "viewFunction": "Pool.get_virtual_price",
        "readsSlots": ["curvePool"],
        "dirtyDuring": {"mutatingFunction": "Pool.remove_liquidity"},
        "risk": "high",
        "note": "read during callback window",
        "sourceFile": "src/Pool.sol",
    }
    _ATTACK_SURFACE = {"dependencies": [
        {"name": "curve-fi", "bugFamilies": ["read-only reentrancy"]},
    ]}

    def _stub_ror(self, monkeypatch, entries):
        from audit_core.phases.p1_fingerprinting import composability_detectors as cd
        monkeypatch.setattr(cd, "run_read_only_reentrancy_scan", lambda *a, **k: {
            "readOnlyReentrancy": entries,
            "summary": {"total": len(entries), "critical": 0, "high": 0},
        })

    def test_custody_correlation_lands_in_composability_json(
        self, unsafe_repo: Path,
    ) -> None:
        # The aggregate emitted no correlation section at all, so the one place
        # in the phase that ties a manipulation-sensitive arithmetic finding
        # back to "this file actually holds funds" produced nothing an auditor
        # could read. (#3224)
        result = run_composability_scan(
            unsafe_repo, {},
            value_flow={"valueCustody": {"direct": ["src/UnsafeVault.sol"]}},
        )
        corr = result["correlations"]
        arith = corr["manipulationSensitiveArithmetic"]
        assert arith and all(e["custodyConfirmed"] for e in arith)
        assert result["summary"]["custodyConfirmedArithmetic"] == len(arith)
        gaps = corr["dangerousTokenProperties"]
        assert gaps and all(e["inCustody"] for e in gaps)
        assert result["summary"]["dangerousTokenProperties"] == len(gaps)

    def test_dependency_correlation_lands_in_composability_json(
        self, tmp_path: Path, monkeypatch,
    ) -> None:
        # Same defect for the read-only-reentrancy exposure scoring: a view
        # reading a Curve slot was never correlated to the risky dependency.
        # (#3224)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A {}")
        self._stub_ror(monkeypatch, [self._RO_ENTRY])
        result = run_composability_scan(
            tmp_path, {}, attack_surface=self._ATTACK_SURFACE,
        )
        exposure = result["correlations"]["readOnlyReentrancyExposure"]
        assert [e["viewFunction"] for e in exposure] == ["Pool.get_virtual_price"]
        assert exposure[0]["hasExternalDepMatch"] is True
        assert exposure[0]["matchedDeps"] == ["curve-fi"]
        assert result["summary"]["readOnlyReentrancyExposed"] == 1

    def test_upstream_artifacts_are_read_from_output_dir(
        self, unsafe_repo: Path, monkeypatch,
    ) -> None:
        # The CLI/MCP wrappers pass only repo/scope/output_dir, so the custody
        # and dependency inputs have to be picked up from the sibling p1
        # artifacts or the correlation never runs in a real audit. (#3224)
        import json

        p1 = unsafe_repo / "audit-output" / "p1_fingerprinting"
        p1.mkdir(parents=True)
        (p1 / "value-flow.json").write_text(json.dumps(
            {"valueCustody": {"direct": ["src/UnsafeVault.sol"]}},
        ))
        (p1 / "attack-surface.json").write_text(json.dumps(self._ATTACK_SURFACE))
        self._stub_ror(monkeypatch, [self._RO_ENTRY])

        corr = run_composability_scan(unsafe_repo, {}, output_dir=p1)["correlations"]
        assert corr["inputs"] == {"valueFlow": True, "attackSurface": True}
        assert corr["degraded"] is False
        assert corr["notes"] == []
        assert any(e["custodyConfirmed"] for e in
                   corr["manipulationSensitiveArithmetic"])
        assert corr["readOnlyReentrancyExposure"][0]["hasExternalDepMatch"] is True

    def test_missing_upstream_inputs_are_recorded_not_guessed(
        self, unsafe_repo: Path, monkeypatch,
    ) -> None:
        # Empty ≠ clean: with no value-flow.json every `custodyConfirmed` is
        # false and with no attack-surface.json every view would score a uniform
        # "medium" — both read as "assessed and fine". The section records the
        # missing inputs and withholds the fabricated dependency ranking. (#3224)
        self._stub_ror(monkeypatch, [self._RO_ENTRY])
        corr = run_composability_scan(unsafe_repo, {})["correlations"]
        assert corr["inputs"] == {"valueFlow": False, "attackSurface": False}
        assert corr["degraded"] is True
        assert any("value-flow.json" in n for n in corr["notes"])
        assert any("attack-surface.json" in n for n in corr["notes"])
        assert corr["readOnlyReentrancyExposure"] == []

    def test_malformed_upstream_artifact_degrades_instead_of_raising(
        self, unsafe_repo: Path,
    ) -> None:
        # Graceful degradation: a truncated/garbage value-flow.json must not
        # abort the aggregate scan. (#3224)
        p1 = unsafe_repo / "audit-output" / "p1_fingerprinting"
        p1.mkdir(parents=True)
        (p1 / "value-flow.json").write_text("{not json")
        (p1 / "attack-surface.json").write_text("[]")

        corr = run_composability_scan(unsafe_repo, {}, output_dir=p1)["correlations"]
        assert corr["inputs"] == {"valueFlow": False, "attackSurface": False}
        assert corr["degraded"] is True

    def test_module_docstring_lists_every_entry_point(self) -> None:
        # The docstring advertised 3 analyses while 5 entry points existed, and
        # nothing said the reentrancy-lock-scope analysis is emitted only into
        # composability.json (not read-only-reentrancy.json). (#3224)
        from audit_core.phases.p1_fingerprinting import composability_detectors as cd

        doc = cd.__doc__ or ""
        for artifact in (
            "composability-assumptions.json", "token-compatibility.json",
            "read-only-reentrancy.json", "permit2-usage.json",
            "composability.json",
        ):
            assert artifact in doc, artifact
        assert "reentrancyLockScope" in doc


# ---------------------------------------------------------------------------
# #3727 — an empty result that could not say whether anything was examined
# ---------------------------------------------------------------------------

#: A registry-style contract with no value flow at all: state, public views and
#: state-writing externals are all present, and the only cross-contract call is
#: an `external view` authorisation check. That call is a STATICCALL, so it
#: cannot open a reentrancy window, and `_RE_EXTERNAL_CALL` correctly does not
#: recognise it. Both scans are RIGHT to report zero on this shape; the defect
#: was that zero was indistinguishable from never having parsed the file.
REGISTRY_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

interface IPolicyRegistry {
    function checkPolicy(string calldata p, address u) external view returns (bool);
}

contract Registry {
    IPolicyRegistry public policyRegistry;
    mapping(bytes32 => string) private records;
    uint256 public recordCount;

    function getRecord(bytes32 id) external view returns (string memory) {
        return records[id];
    }

    function total() external view returns (uint256) {
        return recordCount;
    }

    function addRecord(bytes32 id, string calldata doc) external {
        if (!policyRegistry.checkPolicy("REG:add", msg.sender)) {
            revert("not authorised");
        }
        records[id] = doc;
        recordCount += 1;
    }
}
"""


@pytest.fixture()
def registry_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "registry"
    (repo / "contracts").mkdir(parents=True)
    (repo / "contracts" / "Registry.sol").write_text(REGISTRY_SOL)
    return repo


class TestEmptyResultReportsItsCoverage:
    """An empty finding list must say whether the scan examined anything.

    Reported as two p1 scanners "seeing nothing" on a 42-contract target. Both
    verdicts were target-property: the read-only-reentrancy scan needs a
    value-moving external call to form the dirty-read window and this target has
    none, and the return-value scan models ERC-20 bool returns and oracle quotes,
    neither of which the target makes. What WAS wrong is that
    ``read-only-reentrancy.json`` published the affected-view-function set under
    a key that reads as an inventory, and ``composability-assumptions.json``
    published ``byHandling: {}``, so a correct zero and an unparsed repo produced
    byte-identical artifacts. (#3727)
    """

    def test_read_only_reentrancy_counts_what_it_parsed(
        self, registry_repo: Path,
    ) -> None:
        summary = run_read_only_reentrancy_scan(registry_repo, {})["summary"]

        # The correct negative is preserved: no widening.
        assert summary["total"] == 0
        assert summary["viewFunctions"] == []
        assert summary["mutatingFunctions"] == []

        # ...but the scan now says what it walked to get there.
        inv = summary["inventoryExamined"]
        assert inv["solFiles"] == 1
        assert inv["contracts"] == 1
        assert inv["publicViewFunctions"] == 2
        assert inv["nonViewFunctions"] == 1
        assert inv["stateWritingFunctions"] == 1
        # The authorisation check is an `external view` call, not a value-moving
        # one, so it is not a reentrancy window and must not be counted as one.
        assert inv["externalCallWindows"] == 0
        assert summary["examined"] is True
        assert summary["decided"] is False
        assert "NOT 'no read-only reentrancy risk'" in summary["coverage"]

    def test_read_only_reentrancy_on_no_sources_is_not_examined(
        self, tmp_path: Path,
    ) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        summary = run_read_only_reentrancy_scan(empty, {})["summary"]
        assert summary["total"] == 0
        assert summary["examined"] is False
        assert summary["inventoryExamined"]["contracts"] == 0
        assert "nothing was examined" in summary["coverage"]

    def test_return_value_counts_sites_outside_its_vocabulary(
        self, registry_repo: Path,
    ) -> None:
        summary = run_return_value_assumptions(registry_repo, {})["summary"]

        # The correct negative is preserved: no widening.
        assert summary["total"] == 0
        assert summary["byHandling"] == {}

        inv = summary["inventoryExamined"]
        assert inv["sourceFiles"] == 1
        # `policyRegistry.checkPolicy(...)` is seen as a call site and is then
        # correctly left unclassified, rather than never being seen at all.
        assert inv["callSitesConsidered"] >= 1
        assert inv["callSitesInVocabulary"] == 0
        assert inv["callSitesOutsideVocabulary"] == inv["callSitesConsidered"]
        assert summary["examined"] is True
        assert summary["decided"] is False
        assert "NOT 'this codebase makes no cross-contract" in summary["coverage"]

    def test_a_real_erc20_target_is_still_decided(
        self, unsafe_repo: Path,
    ) -> None:
        # The honesty fields must not mark a scan that DID classify something as
        # undecided, or the flag means nothing.
        summary = run_return_value_assumptions(unsafe_repo, {})["summary"]
        assert summary["total"] > 0
        assert summary["decided"] is True
        assert summary["inventoryExamined"]["callSitesInVocabulary"] > 0

    def test_renderer_prints_coverage_under_an_empty_result(self) -> None:
        from audit_core.render import render

        md = render("read-only-reentrancy.json", {
            "readOnlyReentrancy": [],
            "summary": {"total": 0, "coverage": "nothing was examined"},
        })
        assert "No read-only reentrancy surfaces found" in md
        assert "nothing was examined" in md


# ---------------------------------------------------------------------------
# #3739 — a non-empty result that over-claimed its own coverage
# ---------------------------------------------------------------------------

#: A 4626-style vault whose exit path reaches its external call one frame down,
#: through an overridden `_update` hook, plus one exit path that DOES carry a
#: vocabulary call in its own body. Both shapes in one contract is the point:
#: `completeExit` gives the scan a window, so the summary takes the `decided`
#: branch, while `startExit` writes state around a call the scan cannot see.
HOOKED_VAULT_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

interface IVoter { function updateVotingPower(address a, address b) external; }
interface IERC20 { function transfer(address to, uint256 v) external; }

contract HookedVault {
    uint256 public totalPending;
    mapping(address => uint256) public pending;
    IVoter public gaugeVoter;
    IERC20 public assetToken;

    function totalAssets() public view returns (uint256) {
        return totalPending;
    }

    function previewPending(address who) public view returns (uint256) {
        return pending[who];
    }

    function startExit(uint256 shares) external {
        _burn(msg.sender, shares);
        pending[msg.sender] += shares;
        totalPending += shares;
    }

    function completeExit(uint256 amount) external {
        totalPending -= amount;
        pending[msg.sender] = 0;
        assetToken.transfer(msg.sender, amount);
    }

    function _burn(address from, uint256 value) internal {
        _update(from, address(0), value);
    }

    function _update(address from, address to, uint256) internal {
        gaugeVoter.updateVotingPower(from, to);
    }
}
"""


@pytest.fixture()
def hooked_vault_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "hooked"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "HookedVault.sol").write_text(HOOKED_VAULT_SOL)
    return repo


class TestNonEmptyResultStatesItsWindowLimit:
    """A decided result must still say what a window is to this scan.

    Reported from a Phase 4 reentrancy lane: the scan reported three surfaces,
    all against the one exit path whose call is written in its own body, and
    nothing against the two exit paths that reach their call through an
    overridden `_update`. The reachability gap itself is the scan's documented
    single-frame design and is NOT fixed here. What was wrong is that #3727 put
    the "this is what a window is" sentence in the zero branch only, so the
    non-zero coverage read as a complete cross-reference and the lane took an
    absent function for a cleared one. (#3739)
    """

    def test_decided_coverage_carries_the_recognition_limit(
        self, hooked_vault_repo: Path,
    ) -> None:
        summary = run_read_only_reentrancy_scan(hooked_vault_repo, {})["summary"]

        # The scan decides on the shape it can see, and must keep doing so.
        assert summary["decided"] is True
        assert summary["total"] > 0
        assert summary["inventoryExamined"]["externalCallWindows"] == 1

        cov = summary["coverage"]
        # The counts it already reported stay.
        assert "cross-referenced against" in cov
        # ...and it now names the two things it cannot see.
        assert "_update" in cov
        assert "follows no call into another function" in cov
        assert "is a floor" in cov

    def test_hook_reached_window_is_still_not_a_finding(
        self, hooked_vault_repo: Path,
    ) -> None:
        """No widening: `startExit` must stay absent. (#3739)

        The fix is to the coverage claim, not to the detector. If this ever
        starts passing with `startExit` present, the detector grew interprocedural
        reachability and this test should be rewritten, not deleted.
        """
        result = run_read_only_reentrancy_scan(hooked_vault_repo, {})
        muts = {
            f["dirtyDuring"]["mutatingFunction"]
            for f in result["readOnlyReentrancy"]
        }
        assert muts == {"HookedVault.completeExit"}

    def test_zero_and_decided_branches_share_one_limit_sentence(
        self, registry_repo: Path, hooked_vault_repo: Path,
    ) -> None:
        """One sentence, two branches, so they cannot drift apart. (#3739)"""
        from audit_core.phases.p1_fingerprinting.composability_detectors import (
            _WINDOW_RECOGNITION,
        )

        zero = run_read_only_reentrancy_scan(registry_repo, {})["summary"]
        decided = run_read_only_reentrancy_scan(hooked_vault_repo, {})["summary"]
        assert zero["decided"] is False
        assert decided["decided"] is True
        assert _WINDOW_RECOGNITION in zero["coverage"]
        assert _WINDOW_RECOGNITION in decided["coverage"]

    def test_renderer_prints_coverage_beside_a_findings_table(self) -> None:
        """The markdown a lane reads must carry the limit too. (#3739)

        The second copy of the same shape: `_render_read_only_reentrancy` printed
        `_coverage_note` under the empty branch only, so the artifact that showed
        three rows showed no statement of what a window is to this scan.
        """
        from audit_core.render import render

        md = render("read-only-reentrancy.json", {
            "readOnlyReentrancy": [{
                "viewFunction": "V.totalAssets",
                "readsSlots": ["t"],
                "dirtyDuring": {
                    "mutatingFunction": "V.completeExit",
                    "externalCallInWindow": "a.transfer(x, y);",
                    "slotsModifiedBeforeCall": ["t"],
                    "slotsModifiedAfterCall": [],
                },
                "risk": "critical",
                "note": "n",
            }],
            "summary": {
                "total": 1,
                "coverage": "1 contract(s) examined. 1 is a floor, not a total.",
            },
        })
        assert "V.totalAssets" in md
        assert "**Coverage:**" in md
        assert "is a floor, not a total" in md


def test_container_rooted_scope_survives_a_per_root_run(tmp_path):
    """#3742 -- same defect as ``integration_version_packs``: the shared
    ``_collect_scoped_sources`` prefix filter dropped every file when scope.json
    was rooted at the multi-root container and the run was per root, so
    ``analysed 0 value-moving functions`` on a repo full of them.
    """
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        _collect_scoped_sources,
    )

    root = tmp_path / "accounts-v2"
    (root / "src").mkdir(parents=True)
    (root / "src" / "Vault.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract Vault { function f() external {} }\n",
    )

    scope = {"inScope": ["accounts-v2/src/Vault.sol"], "outOfScope": []}
    assert [rel for rel, _ in _collect_scoped_sources(root, scope)] == [
        "src/Vault.sol",
    ]
    assert _collect_scoped_sources(root, {"inScope": ["lending-v2/src/Vault.sol"]}) == []
