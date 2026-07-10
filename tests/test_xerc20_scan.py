"""Golden fixtures and wiring tests for the ERC-7281/7802 xerc20-scan pass."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.xerc20_scan import find_xerc20_issues

# Bad: mint consumes no per-bridge rate limit, and crosschainMint has no caller
# authorisation.
BAD = """
contract BadXERC20 is IXERC20 {
    mapping(address => uint256) public mintingLimit;

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function crosschainMint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
"""

# Good: mint consumes the minter limit; crosschainMint gates on the bridge.
GOOD = """
contract GoodXERC20 is IXERC20 {
    mapping(address => uint256) public mintingLimit;
    address public immutable BRIDGE;

    function mint(address to, uint256 amount) external {
        _useMinterLimits(msg.sender, amount);
        _mint(to, amount);
    }

    function crosschainMint(address to, uint256 amount) external {
        require(msg.sender == BRIDGE, "not bridge");
        _mint(to, amount);
    }
}
"""

# Not an xERC20 / ERC-7802 token at all.
NOT_XERC20 = """
contract PlainToken {
    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_xerc20_issues([("T.sol", src)])}


def test_mint_no_rate_limit_flagged():
    assert "xerc20-mint-no-rate-limit" in _shapes(BAD)


def test_crosschain_unauthorized_flagged():
    assert "erc7802-crosschain-unauthorized" in _shapes(BAD)


def test_good_xerc20_quiet():
    assert _shapes(GOOD) == set()


def test_non_xerc20_ignored():
    assert _shapes(NOT_XERC20) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Token.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "xerc20-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "xerc20-scan")
    assert any(
        f["detector"] == "erc7802-crosschain-unauthorized"
        for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import xerc20_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(xerc20_scan(str(repo), str(out)))
    assert any(r["tool"] == "xerc20-scan" for r in payload["runs"])
