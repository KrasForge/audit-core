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


# --- regression: the bare `\blimit` alternative / no comment stripping (#1891) --

# A comment mentioning "limit" must NOT be read as real rate-limit consumption
# (the reproduction from the finding).
LIMIT_IN_COMMENT = """
contract CommentXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        // supply limit is enforced off-chain
        _mint(to, amount);
    }
}
"""

# An unrelated identifier that happens to start with "limit" must NOT suppress
# the finding (the old `\blimit` alternative matched "limitOrder").
LIMITORDER_IDENT = """
contract LimitOrderXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        uint256 limitOrder = 5;
        _mint(to, amount);
    }
}
"""

# A revert string mentioning "limit" must NOT suppress the finding.
LIMIT_REVERT_STRING = """
contract RevertXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        require(amount > 0, "exceeds limit");
        _mint(to, amount);
    }
}
"""

# A *real* limit-API token appearing only in a comment must NOT credit the
# function with consuming the per-bridge limit (needs comment stripping).
LIMIT_TOKEN_IN_COMMENT = """
contract TodoXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        // TODO: call mintingCurrentLimitOf(msg.sender) and decrement it
        _mint(to, amount);
    }
}
"""

# A real limit-API token appearing only in a string literal must NOT credit the
# function either (needs string stripping).
LIMIT_TOKEN_IN_STRING = """
contract StringXERC20 is IXERC20 {
    function mint(address to, uint256 amount) external {
        emit Log("mintingCurrentLimitOf");
        _mint(to, amount);
    }
}
"""

# An auth token appearing only in a comment must NOT credit the crosschain fn
# with a caller-authorisation gate (needs comment stripping).
CROSSCHAIN_AUTH_IN_COMMENT = """
contract CommentBridgeXERC20 is IXERC20 {
    function crosschainMint(address to, uint256 amount) external {
        // onlyBridge should guard this but does not
        _mint(to, amount);
    }
}
"""


def test_limit_in_comment_still_flagged():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_IN_COMMENT)


def test_limitorder_identifier_still_flagged():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMITORDER_IDENT)


def test_limit_revert_string_still_flagged():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_REVERT_STRING)


def test_limit_token_in_comment_not_credited():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_TOKEN_IN_COMMENT)


def test_limit_token_in_string_not_credited():
    assert "xerc20-mint-no-rate-limit" in _shapes(LIMIT_TOKEN_IN_STRING)


def test_crosschain_auth_in_comment_still_flagged():
    assert "erc7802-crosschain-unauthorized" in _shapes(CROSSCHAIN_AUTH_IN_COMMENT)


def test_real_limit_consumption_still_quiet():
    # Guard against over-stripping: genuine `mintingCurrentLimitOf` in code still
    # credits the function.
    src = """
    contract RealLimit is IXERC20 {
        function mint(address to, uint256 amount) external {
            require(amount <= mintingCurrentLimitOf(msg.sender), "over");
            _mint(to, amount);
        }
    }
    """
    assert "xerc20-mint-no-rate-limit" not in _shapes(src)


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
