"""Regressions for p0/p1 defects found in review: unary/nested state writes in
graph_analysis, erc_compliance scanning raw comments and dropping files outside
the first source dir, and engagement_source's host-unanchored GitHub match."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.phases.p0_scoping.engagement_source import (
    build_engagement_source,
    normalize_repo_url,
)
from audit_core.phases.p1_fingerprinting import graph_analysis as ga
from audit_core.phases.p1_fingerprinting.erc_compliance import run_erc_compliance

# ── graph_analysis: unary / delete / nested-index state writes ─────────────


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("totalShares--;", ["totalShares"]),
        ("totalShares++;", ["totalShares"]),
        ("++nonce;", ["nonce"]),
        ("--nonce;", ["nonce"]),
        ("delete shares[msg.sender];", ["shares"]),
        ("shares[users[i]] = 0;", ["shares"]),
        ("nonces[owner]++;", ["nonces"]),
        ("a -= b--;", ["a", "b"]),
        ("if (x == 1) {", []),
    ],
)
def test_state_write_names_cover_unary_and_nested(line: str, expected: list[str]) -> None:
    assert ga._state_write_names(line) == expected


def test_state_write_regex_keeps_group1_contract() -> None:
    # p6 chain_substrate reads `_RE_STATE_WRITE.group(1)`; the assignment forms
    # must still come back exactly as before, plus the nested index.
    hits = [m.group(1) for m in ga._RE_STATE_WRITE.finditer(
        "balances[msg.sender] = 0; queue[i] += v; s.total -= x; "
        "plain = 1; shares[users[i]] = 0;")]
    assert hits == ["balances", "queue", "s", "plain", "shares"]


_POOL = """pragma solidity ^0.8.20;
contract Pool {
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    function getPrice() external view returns (uint256) {
        return address(this).balance * 1e18 / totalShares;
    }

    function withdraw() external {
        uint256 s = shares[msg.sender];
        (bool ok, ) = payable(msg.sender).call{value: s}("");
        require(ok);
        delete shares[msg.sender];
        totalShares--;
    }
}
"""


def test_read_only_reentrancy_sees_delete_and_decrement(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Pool.sol").write_text(_POOL)
    found = ga._scan_read_only_reentrancy(tmp_path)
    assert len(found) == 1
    entry = found[0]
    assert entry.viewFunction == "Pool.getPrice"
    assert entry.dirtyDuring.mutatingFunction == "Pool.withdraw"
    assert set(entry.dirtyDuring.slotsModifiedAfterCall) == {"shares", "totalShares"}


def test_dirty_state_at_sees_unary_writes() -> None:
    lines = ["delete shares[a];", "total++;", "hook.call();"]
    assert ga._dirty_state_at(lines, 2, {"shares", "total"}) == ["shares", "total"]


# ── erc_compliance ─────────────────────────────────────────────────────────

_VAULT = """pragma solidity ^0.8.20;
import {ERC4626} from "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";
contract Vault is ERC4626 {
    /// @dev Rounds down. Never use Math.Rounding.Ceil here: that favours the depositor.
    function convertToShares(uint256 assets) public view override returns (uint256) {
        // NB: mulDivUp would be wrong here
        return _convertToShares(assets, Math.Rounding.Floor);
    }
    // TODO: add virtual shares / _decimalsOffset to mitigate inflation
}
"""

_TOKEN = """pragma solidity ^0.8.0;
contract Token {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;
    function transfer(address to, uint256 a) external { balanceOf[to] += a; }
    function transferFrom(address f, address to, uint256 a) external returns (bool) { return true; }
    function approve(address s, uint256 a) external returns (bool) { return true; }
}
"""


def test_erc4626_checks_ignore_comments(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(_VAULT)
    res = run_erc_compliance(tmp_path, {}, {}, output_dir=tmp_path / "out")
    by_id = {c.checkId: c for c in res.checks}
    assert by_id["ERC4626-ROUND-01"].status == "pass"
    assert by_id["ERC4626-INFLATE-01"].status == "warning"


def test_erc_compliance_scans_every_selected_dir(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "contracts").mkdir()
    (tmp_path / "src" / "Helper.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "library Helper { function f() internal pure returns (uint) { return 1; } }\n")
    (tmp_path / "contracts" / "Token.sol").write_text(_TOKEN)
    res = run_erc_compliance(tmp_path, {}, {}, output_dir=tmp_path / "out")
    assert "ERC-20" in res.detectedStandards
    assert res.notes.startswith("scanned 2 files")


# ── engagement_source ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url",
    [
        "https://notgithub.com/evil/repo",
        "https://evil.io/github.com/a/b",
        "https://github.com.evil.io/a/b",
        "git@gitlab.com:a/b.git",
    ],
)
def test_normalize_repo_url_requires_github_host(url: str) -> None:
    assert normalize_repo_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "ssh://git@github.com/a/b.git",
        "github.com/a/b",
        "https://www.github.com/a/b",
        "https://github.com:443/a/b?tab=readme",
        "https://GitHub.com/a/b#readme",
    ],
)
def test_normalize_repo_url_github_forms(url: str) -> None:
    assert normalize_repo_url(url) == "https://github.com/a/b"


def test_credentialed_competition_url_does_not_crash() -> None:
    # `redact` yields `https://[REDACTED]@host/…`, which `urlparse` rejected as
    # a malformed IPv6 literal, raising out of build_engagement_source.
    src = build_engagement_source(
        "https://ghp_tok@cantina.xyz/competitions/x", "https://ghp_x@github.com/O/R")
    assert src.platform == "cantina"
    assert "ghp_tok" not in src.competitionUrl
    assert src.repositoryUrl == "https://github.com/O/R"
