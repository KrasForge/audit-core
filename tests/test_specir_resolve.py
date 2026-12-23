"""Generated tests call only getters that the target has."""

import shutil

import pytest

from audit_core.phases.p5_dynamic_analysis.halmos_harness import generate_halmos_tests
from audit_core.phases.p5_dynamic_analysis.invariant_families import derive
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    _augment_with_library,
    generate_handler,
)
from audit_core.specir_resolve import getters

SOURCE = """pragma solidity ^0.8.0;
interface IERC20 { function balanceOf(address) external view returns (uint256); }
abstract contract Base {
    IERC20 public token;
    function paused() public view returns (bool) { return false; }
}
contract Pool is Base {
    struct Row { mapping(address => uint256) offset; }
    mapping(address => uint256) internal hidden;
    mapping(address => mapping(address => uint256)) public pairs;
    mapping(address => uint256) public shares;
    mapping(address => uint256[]) public bids;
    uint256[] public queue;
    function _pay(address to) internal {}
    function deposit() external payable { shares[msg.sender] += msg.value; }
}
"""


def test_getters_follow_the_bases_and_skip_what_is_not_public():
    assert getters(SOURCE, "Pool") == {
        ("token", 0), ("paused", 0), ("pairs", 2), ("shares", 1), ("bids", 2), ("queue", 1),
        ("deposit", 0)}
    assert getters(SOURCE, "Elsewhere") is None


def test_the_ledger_is_one_that_can_be_read():
    # `offset`, `hidden` and `pairs` come first in the source.
    facts, families = derive(SOURCE)
    assert facts.ledgers == ("shares", "pairs") and facts.token_accessor == "token"
    assert [f.id for f in families] == ["fam-solvency"], "bids has no length getter"
    handler = generate_handler("Pool", "src/Pool.sol", [], SOURCE)
    assert "target.shares(actors[i])" in handler
    assert "getBidsLength" not in handler


def test_a_written_length_getter_is_used():
    source = SOURCE.replace("function _pay", "function getBidsLength(address a) external view "
                            "returns (uint256) { return bids[a].length; }\n    function _pay")
    assert "target.getBidsLength(actors[i])" in generate_handler("Pool", "p", [], source)


def test_no_readable_ledger_means_no_solvency_check():
    source = SOURCE.replace("public shares", "private shares").replace("public pairs", "pairs")
    assert derive(source)[1] == []
    assert "ledgerTotal" not in generate_handler("Pool", "src/Pool.sol", [], source)


NESTED = SOURCE.replace("public shares", "private shares")


def test_a_ledger_with_two_keys_is_read_for_the_custodied_asset():
    assert "target.pairs(actors[i], address(target.token()))" in generate_handler(
        "Pool", "src/Pool.sol", [], NESTED)


def test_a_harness_without_a_handler_does_not_name_one():
    invariants = _augment_with_library([], SOURCE, "Pool")
    assert "fam-solvency" in [i.id for i in invariants]
    text = generate_halmos_tests(invariants, [], "Pool", "src/Pool.sol", source_text=SOURCE)
    assert "handler." not in text and "todo_fam_solvency" in text


@pytest.mark.skipif(not shutil.which("forge"), reason="needs forge")
@pytest.mark.parametrize("source", [SOURCE, NESTED, NESTED.replace("IERC20 public", "IERC20")])
def test_the_handler_compiles(tmp_path, source):
    from audit_core.runner import run

    (tmp_path / "src").mkdir()
    (tmp_path / "test").mkdir()
    (tmp_path / "lib/forge-std/src").mkdir(parents=True)
    (tmp_path / "foundry.toml").write_text("[profile.default]\n")
    (tmp_path / "src/Pool.sol").write_text(source)
    (tmp_path / "lib/forge-std/src/Test.sol").write_text(
        "pragma solidity ^0.8.0;\ninterface Vm { function prank(address) external; "
        "function deal(address, uint256) external; function startPrank(address) external; "
        "function stopPrank() external; }\ncontract Test {\n    Vm internal constant vm = "
        "Vm(address(uint160(uint256(keccak256('hevm cheat code')))));\n"
        "    event log_named_uint(string key, uint256 val);\n"
        "    function deal(address, address, uint256) internal {}\n}\n")
    (tmp_path / "test/Handler.sol").write_text(
        generate_handler("Pool", "src/Pool.sol", [], source))
    done = run(["forge", "build"], cwd=tmp_path, timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
