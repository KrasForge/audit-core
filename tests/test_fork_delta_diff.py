"""Tests for fork-delta extraction and hunk classification (#228)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.fork_delta import (
    base_source,
    diff_sources,
)

BASE = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")


def test_snapshot_loads():
    assert BASE is not None
    assert "contract UniswapV2ERC20" in BASE


def test_missing_snapshot_returns_none():
    assert base_source("uniswap-v2-core", "1.0.0", "DoesNotExist") is None


def test_identical_source_has_no_hunk():
    assert diff_sources(BASE, BASE, "ERC20.sol") == []


def test_whitespace_and_comment_only_change_no_hunk():
    fork = BASE.replace(
        "    function approve(address spender, uint value) external returns (bool) {",
        "        function approve(address spender, uint value) external returns (bool) { // note",
    ).replace("using SafeMath for uint;", "using SafeMath for uint;\n\n")
    assert diff_sources(BASE, fork, "ERC20.sol") == []


def test_constant_change_is_modified_constant():
    fork = BASE.replace(
        "uint8 public constant decimals = 18;",
        "uint8 public constant decimals = 6;",
    )
    hunks = diff_sources(BASE, fork, "ERC20.sol")
    assert any(h.kind == "modified-constant" for h in hunks)
    assert all(h.file == "ERC20.sol" for h in hunks)


def test_logic_change_is_modified_logic():
    fork = BASE.replace(
        "require(deadline >= block.timestamp",
        "require(deadline <= block.timestamp",
    )
    hunks = diff_sources(BASE, fork, "ERC20.sol")
    assert any(h.kind == "modified-logic" for h in hunks)


def test_injected_function_is_added():
    inject = (
        "    function backdoor(address to, uint value) external {\n"
        "        balanceOf[to] = value;\n"
        "    }\n\n"
    )
    fork = BASE.replace(
        "    function _mint(address to, uint value) internal {",
        inject + "    function _mint(address to, uint value) internal {",
    )
    hunks = diff_sources(BASE, fork, "ERC20.sol")
    assert any(h.kind == "added" for h in hunks)


def test_removed_function_is_removed():
    fork = BASE.replace(
        "    function transfer(address to, uint value) external returns (bool) {\n"
        "        _transfer(msg.sender, to, value);\n"
        "        return true;\n"
        "    }\n",
        "",
    )
    hunks = diff_sources(BASE, fork, "ERC20.sol")
    assert any(h.kind == "removed" for h in hunks)


def test_hunk_line_numbers_are_fork_relative():
    fork = BASE.replace(
        "uint8 public constant decimals = 18;",
        "uint8 public constant decimals = 6;",
    )
    hunk = next(h for h in diff_sources(BASE, fork, "ERC20.sol")
                if h.kind == "modified-constant")
    assert 1 <= hunk.start_line <= 20
    assert hunk.end_line >= hunk.start_line


def test_to_dict_shape():
    fork = BASE.replace("decimals = 18;", "decimals = 7;")
    hunk = diff_sources(BASE, fork, "ERC20.sol")[0]
    d = hunk.to_dict()
    assert set(d) == {"file", "startLine", "endLine", "kind", "snippet"}
