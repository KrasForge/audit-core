"""Golden fixtures and wiring tests for the ERC-4626 vault-safety pass (#1898).

Regression coverage for the inflation-attack detector's widening to
state-var-cached share math and the broadened decimals-offset mitigation set,
plus the comment/string stripping that keeps the widening false-positive-free.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.phases.p3_automated_triage.vault_scan import (
    find_vault_issues,
    scan_findings,
)

# Classic hand-rolled vault: share price from the live getters, no mitigation.
BAD = """
contract Vault is IERC4626 {
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * totalSupply() / totalAssets();
    }
}
"""

# A previewMint that divides without rounding up (must round in vault's favour).
PREVIEW = """
contract Vault is IERC4626 {
    function previewMint(uint256 shares) public view returns (uint256) {
        return shares * totalAssets() / totalSupply();
    }
}
"""

# Safe: virtual shares seeded into the share math → no inflation exposure.
GOOD = """
contract Vault is IERC4626 {
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * (totalSupply() + virtualShares) / (totalAssets() + 1);
    }
}
"""

NOT_VAULT = """
contract Token is ERC20 {
    function transfer(address to, uint256 a) external returns (bool) { return true; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_vault_issues([("V.sol", src)])}


def test_classic_inflation_attack_flagged():
    assert "inflation-attack" in _shapes(BAD)


def test_preview_rounding_flagged():
    assert "preview-rounding" in _shapes(PREVIEW)


def test_virtual_shares_mitigation_quiet():
    assert "inflation-attack" not in _shapes(GOOD)


def test_non_vault_ignored():
    assert _shapes(NOT_VAULT) == set()


# ---------------------------------------------------------------------------
# Regression fixtures for issue #1898.
# ---------------------------------------------------------------------------

# The share math reads totals cached in state variables (``_totalShares`` /
# ``_totalManaged``) rather than the ``totalSupply()`` / ``totalAssets()``
# getters. The pre-fix regex required the literal calls, so this hand-rolled
# vault's inflation exposure was missed — it must now be flagged.
CACHED_TOTALS = """
contract Vault is IERC4626 {
    uint256 internal _totalShares;
    uint256 internal _totalManaged;
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * _totalShares / _totalManaged;
    }
    function totalAssets() public view returns (uint256) { return _totalManaged; }
}
"""

# ``totalManagedAssets`` on the assets side, ``totalSupply`` (public state-var
# getter, read bare without parens) on the shares side — another cached shape.
CACHED_MANAGED = """
contract Vault is IERC4626 {
    uint256 public totalSupply;
    uint256 public totalManagedAssets;
    function price() public view returns (uint256) {
        return totalSupply * 1e18 / totalManagedAssets;
    }
    function convertToAssets(uint256 s) public view returns (uint256) { return s; }
    function totalAssets() public view returns (uint256) { return totalManagedAssets; }
}
"""

# Safe vault seeding the offset through a CONSTANT_CASE ``DECIMALS_OFFSET`` name
# — not covered by the pre-fix mitigation regex, so it was mis-flagged.
OFFSET_CONST = """
contract Vault is IERC4626 {
    uint8 internal constant DECIMALS_OFFSET = 3;
    function convertToShares(uint256 a) public view returns (uint256) {
        return a * totalSupply() / totalAssets();
    }
}
"""

# Safe vault exposing the exponent through the singular ``_decimalOffset()``.
OFFSET_SINGULAR = """
contract Vault is IERC4626 {
    function _decimalOffset() internal pure returns (uint8) { return 6; }
    function convertToShares(uint256 a) public view returns (uint256) {
        return a * totalSupply() / totalAssets();
    }
}
"""

# The only ``totalShares / totalAssets`` occurrence lives in a comment; the real
# code uses a request-time rate. With the widened bare-identifier matching, an
# unstripped scan would false-match the prose — stripping must keep it quiet.
COMMENT_ONLY_MATH = """
contract Vault is IERC4626 {
    // conversion is shares = totalShares / totalAssets in the naive design
    function convertToShares(uint256 a) public view returns (uint256) {
        return a * requestRate / 1e18;
    }
    function totalAssets() public view returns (uint256) { return 1; }
}
"""

# A previewMint whose only ``/`` is inside a comment must not trip the
# preview-rounding heuristic (which fires on a bare ``/`` with no round-up).
PREVIEW_COMMENT_SLASH = """
contract Vault is IERC4626 {
    function previewMint(uint256 shares) public pure returns (uint256) {
        /* returns the assets/share ratio, exact */
        return shares;
    }
}
"""


def test_cached_state_var_share_math_flagged():
    # Pre-fix the literal-call requirement missed cached totals; now caught.
    assert "inflation-attack" in _shapes(CACHED_TOTALS)


def test_cached_managed_assets_share_math_flagged():
    assert "inflation-attack" in _shapes(CACHED_MANAGED)


def test_decimals_offset_constant_suppresses():
    # A CONSTANT_CASE decimals-offset is a real mitigation → no false positive.
    assert "inflation-attack" not in _shapes(OFFSET_CONST)


def test_singular_decimal_offset_suppresses():
    assert "inflation-attack" not in _shapes(OFFSET_SINGULAR)


def test_comment_only_share_math_not_flagged():
    # Widened matching must not fire on share math that exists only in prose.
    assert "inflation-attack" not in _shapes(COMMENT_ONLY_MATH)


def test_preview_slash_in_comment_not_flagged():
    # A ``/`` only inside a comment must not trip preview-rounding after stripping.
    assert "preview-rounding" not in _shapes(PREVIEW_COMMENT_SLASH)


def test_scan_findings_severity_and_tag():
    findings = scan_findings([("V.sol", BAD)])
    inflation = [f for f in findings if f.detector == "inflation-attack"]
    assert inflation and inflation[0].severity == "high"
    assert inflation[0].description.startswith("[erc4626-vault]")


# ---------------------------------------------------------------------------
# Regression fixtures for issue #2643 — preview division written without a
# literal ``/``.
# ---------------------------------------------------------------------------

# solmate style: the round-down division is spelled ``mulDivDown`` and the body
# contains no ``/`` at all, so the pre-fix ``"/" in body`` gate skipped it.
PREVIEW_MULDIV_DOWN = """
contract Vault is IERC4626 {
    function totalAssets() public view returns (uint256) { return 1; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function previewWithdraw(uint256 assets) public view returns (uint256) {
        return assets.mulDivDown(totalSupply(), totalAssets());
    }
}
"""

# OpenZeppelin style: ``Math.mulDiv(..., Math.Rounding.Floor)`` — again no
# literal ``/``, and ``Rounding.Floor`` is explicitly the wrong direction.
PREVIEW_ROUNDING_FLOOR = """
contract Vault is IERC4626 {
    function totalAssets() public view returns (uint256) { return 1; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function previewMint(uint256 shares) public view returns (uint256) {
        return shares.mulDiv(totalAssets(), totalSupply(), Math.Rounding.Floor);
    }
}
"""

# SafeMath-style ``.div(...)`` — a third division spelling with no ``/``.
PREVIEW_SAFEMATH_DIV = """
contract Vault is IERC4626 {
    function totalAssets() public view returns (uint256) { return 1; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function previewWithdraw(uint256 assets) public view returns (uint256) {
        return assets.mul(totalSupply()).div(totalAssets());
    }
}
"""

# The same helper family used *correctly*: ``mulDivUp`` / ``Rounding.Ceil`` now
# reach the gate but must still be suppressed by the round-up check.
PREVIEW_MULDIV_UP = """
contract Vault is IERC4626 {
    function totalAssets() public view returns (uint256) { return 1; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function previewWithdraw(uint256 assets) public view returns (uint256) {
        return assets.mulDivUp(totalSupply(), totalAssets());
    }
    function previewMint(uint256 shares) public view returns (uint256) {
        return shares.mulDiv(totalAssets(), totalSupply(), Math.Rounding.Ceil);
    }
}
"""


def test_preview_muldiv_down_flagged():
    # solmate's ``mulDivDown`` preview rounds in the caller's favour but has no
    # literal ``/``, so the old gate skipped it and an auditor never saw the
    # drain-the-vault preview bug this shape exists to report. (#2643)
    assert "preview-rounding" in _shapes(PREVIEW_MULDIV_DOWN)


def test_preview_rounding_floor_flagged():
    # OZ's ``Math.mulDiv(..., Math.Rounding.Floor)`` states the wrong rounding
    # direction outright, yet the ``"/" in body`` gate let it through unflagged.
    # (#2643)
    assert "preview-rounding" in _shapes(PREVIEW_ROUNDING_FLOOR)


def test_preview_safemath_div_flagged():
    # A SafeMath ``.div(...)`` preview divides without rounding up and likewise
    # carries no literal ``/``. (#2643)
    assert "preview-rounding" in _shapes(PREVIEW_SAFEMATH_DIV)


def test_preview_muldiv_up_still_quiet():
    # Widening the division gate must not cost precision: a preview that rounds
    # up via ``mulDivUp`` / ``Rounding.Ceil`` is correct and stays unflagged, so
    # the change adds no false alarms. (#2643)
    assert "preview-rounding" not in _shapes(PREVIEW_MULDIV_UP)


# ---------------------------------------------------------------------------
# Wiring: CLI + MCP entry points fold into static-analysis.json unchanged.
# ---------------------------------------------------------------------------

def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(CACHED_TOTALS)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    from audit_core.cli import main

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "vault-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "vault-scan")
    assert any(f["detector"] == "inflation-attack" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import vault_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(vault_scan(str(repo), str(out)))
    assert any(r["tool"] == "vault-scan" for r in payload["runs"])


# ---------------------------------------------------------------------------
# Regression fixtures for issue #3700: the OZ *Upgradeable* 4626 family.
#
# The scoping gate was `\bI?ERC4626\b`. `ERC4626Upgradeable` is `ERC4626`
# followed by `U` -- a word char -- so the trailing `\b` failed, the file was
# skipped before any detector ran, and every proxy-deployed vault inheriting
# `@openzeppelin/contracts-upgradeable` got a clean vault-scan row it had not
# earned. The leading `\b` rejected `__ERC4626_init` and `xERC4626` the same
# way. These fixtures are byte-identical to their non-upgradeable twins apart
# from the base-class spelling, so a divergence in findings is the bug.

UPGRADEABLE_BAD = """
contract Vault is ERC4626Upgradeable {
    function initialize(address a) external initializer { __ERC4626_init(a); }
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * totalSupply() / totalAssets();
    }
}
"""

# Only the initializer names the standard -- an upgradeable vault whose base
# list is spelled through an alias still has to be in scope.
INIT_ONLY_BAD = """
contract Vault is VaultBase {
    function initialize(address a) external initializer { __ERC4626_init(a); }
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * totalSupply() / totalAssets();
    }
}
"""

# solmate's rewards-streaming vault: `ERC4626` with an identifier char *before*
# it, which the leading `\b` rejected.
XERC4626_BAD = """
contract Streaming is xERC4626 {
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * totalSupply() / totalAssets();
    }
}
"""


def test_upgradeable_vault_gate_matches_non_upgradeable():
    """#3700: `ERC4626Upgradeable` must scope in exactly like `IERC4626`."""
    assert _shapes(UPGRADEABLE_BAD) == _shapes(BAD) == {"inflation-attack"}


def test_erc4626_initializer_scopes_file_in():
    """#3700: `__ERC4626_init` is the upgradeable family's own tell."""
    assert "inflation-attack" in _shapes(INIT_ONLY_BAD)


def test_prefixed_erc4626_scopes_file_in():
    """#3700: the leading `\\b` also rejected solmate's `xERC4626`."""
    assert "inflation-attack" in _shapes(XERC4626_BAD)


def test_upgradeable_mitigation_still_suppresses():
    """The widened gate scopes files in; it must not weaken the detectors."""
    safe = UPGRADEABLE_BAD.replace("totalAssets()", "(totalAssets() + virtualShares)")
    assert _shapes(safe) == set()
