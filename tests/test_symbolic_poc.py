"""The search for an input that triggers a suspected bug."""

from __future__ import annotations

import json
import shutil
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from audit_core import symbolic_poc as sp

SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Vault {
    uint256 public total; uint256 public paid;
    constructor(address first) { require(first != address(0)); owner = first; total = 1000; }
    function fee(uint256 amount, uint256 amountMax) external {
        require(amount <= amountMax && amountMax < 5000);
        if (amount == 1337) paid = total + 1; else paid = amount % total;
    }
    function safe(uint256 x) external { paid = x % total; }
    function signed(int8 a, bool f, bytes4 s) external {
        if (a == -128 && f && s == 0x12345678) paid = 7;
    }
    function own(uint256 x) external { assert(x != 3); paid = 1; }
    function twice(uint256 x) external {} function twice(address x) external {}
    function list(uint256[] calldata x) external {}
    function hidden(uint256 x) internal {}
    address public owner; IFeed public feed;
    function claim(address next) external { owner = next; }
    function guarded(address next) external { require(msg.sender == owner); owner = next; }
    function setFeed(IFeed next) external { feed = next; }
}
interface IFeed { function price() external view returns (uint256); }
"""
SOURCES = [("src/Vault.sol", SOURCE)]
OVERPAID = {"contract": "Vault", "function": "fee", "condition": "target.paid() > target.total()"}

# Printed by halmos 0.3.3, with its colour codes.
FOUND = """Running 1 tests for test/audit-core/AuditCoreInputSearch.t.sol:AuditCoreInputSearch
\x1b[31mCounterexample:\x20
    p_amountMax_uint256_2f57413_00 = 0x1000
    p_amount_uint256_bbfe147_00 = 0x539\x1b[0m
\x1b[31m[FAIL]\x1b[0m check_input(uint256,uint256) (paths: 4, time: 0.04s, bounds: [])
Symbolic test result: 0 passed; 1 failed; time: 0.25s
"""
NONE = "\x1b[32m[PASS]\x1b[0m check_input(uint256) (paths: 1, time: 0.01s, bounds: [])\n"
REVERTED = """WARNING  check_input(uint256): all paths have been reverted; the setup state or
\x1b[31m[ERROR]\x1b[0m check_input(uint256) (paths: 2, time: 0.01s, bounds: [])
Symbolic test result: 0 passed; 1 failed; time: 0.25s
"""


@pytest.mark.parametrize(("raw", "problem"), [
    ("target.x()", "must be an object"),
    ({"function": "f", "condition": "true"}, "`contract` is required"),
    ({**OVERPAID, "sender": "0x1"}, "unknown key(s) sender"),
    ({**OVERPAID, "setup": "x"}, "`setup` must be a list"),
    (OVERPAID, ""),
])
def test_condition_error(raw, problem):
    assert (sp.condition_error(raw).startswith(problem) if problem else not sp.condition_error(raw))


@pytest.mark.parametrize(("change", "problem"), [
    ({"contract": "Nope"}, "no contract Nope"),
    ({"function": "hidden"}, "no public or external function hidden"),
    ({"function": "twice"}, "overloaded"),
    ({"function": "list"}, "cannot be made symbolic"),
])
def test_what_cannot_be_searched_says_why(change, problem):
    assert problem in sp.resolve({**OVERPAID, **change}, SOURCES)


def test_a_signature_picks_the_overload():
    bug = sp.resolve({**OVERPAID, "function": "twice(address)"}, SOURCES)
    assert bug.params == (("address", "x"),)


def test_an_inherited_function_is_found_and_an_override_hides_it():
    sources = [("src/A.sol", "contract Child is Base { function f(int8 y) public override {} }"),
               ("src/B.sol", "contract Base { function f(int8 x) public virtual {} "
                             "function g(uint z) public {} }")]
    raw = {"contract": "Child", "condition": "true"}
    assert sp.resolve({**raw, "function": "g"}, sources).params == (("uint256", "z"),)
    bug = sp.resolve({**raw, "function": "f"}, sources)
    assert bug.params == (("int8", "y"),) and bug.import_path == "src/A.sol"


def test_the_harness_deploys_with_constructor_arguments_or_as_told():
    assert "target = new Vault(address(this));" in sp.search_test(sp.resolve(OVERPAID, SOURCES))
    told = sp.search_test(sp.resolve({**OVERPAID, "deploy": "new Vault(address(7))",
                                      "setup": ["target.safe(3);"]}, SOURCES))
    assert "target = new Vault(address(7));\n        target.safe(3);" in told


def test_inputs_are_read_by_exact_name_and_without_colour_codes():
    params = (("uint256", "amount"), ("uint256", "amountMax"), ("bool", "unused"))
    assert sp.parse_inputs(FOUND, params) == {
        "amount": "0x539", "amountMax": "0x1000", "unused": "false"}
    assert sp.parse_inputs(NONE, params) is None


@pytest.mark.parametrize(("kind", "word", "text"), [
    ("uint8", 200, "uint8(0xc8)"),
    ("int8", 0x80, "type(int8).min"),
    ("int256", 2**256 - 5, "-5"),
    ("address", 0xBEEF, "address(uint160(0xbeef))"),
    ("bytes4", 0x1234 << 240, f"bytes4(bytes32(uint256({0x1234 << 240:#x})))"),
])
def test_literal(kind, word, text):
    assert sp.literal(kind, word) == text


def _solve(tmp_path, halmos, replay=None):
    (tmp_path / "foundry.toml").write_text("[profile.default]\n")
    forge = json.dumps({"x": {"test_results": replay or {}}})

    def fake(cmd, **_):
        return SimpleNamespace(stdout=halmos if cmd[0] == "halmos" else forge, stderr="")

    with patch.object(sp, "run", fake), patch.object(sp, "which", lambda _t: "/bin/true"):
        out = sp.solve(tmp_path, OVERPAID, SOURCES)
    assert [p.name for p in tmp_path.iterdir()] == ["foundry.toml"], "nothing stays in the target"
    return out


OK = {"status": "Success"}
BAD = {"status": "Failure", "reason": "no"}


@pytest.mark.parametrize(("halmos", "replay", "status", "reason"), [
    (FOUND, {"test_input()": OK, "test_without_call()": BAD}, sp.SOLVED, ""),
    (FOUND, {"test_input()": BAD}, sp.UNDECIDED, "the replay failed: no"),
    (FOUND, {"test_input()": OK, "test_without_call()": OK}, sp.UNDECIDED, "without the call"),
    (FOUND, {}, sp.UNDECIDED, "did not run"),
    (NONE, {}, sp.NOT_FOUND, "one call"),
    (REVERTED, {}, sp.UNDECIDED, "every call reverts"),
    ("Error: Compiler run failed", {}, sp.UNDECIDED, "no verdict"),
])
def test_only_a_replayed_input_is_solved(tmp_path, halmos, replay, status, reason):
    out = _solve(tmp_path, halmos, replay)
    assert out.status == status and reason in out.reason


def test_a_missing_tool_is_a_reason(tmp_path):
    (tmp_path / "foundry.toml").write_text("")
    with patch.object(sp, "which", lambda _t: None):
        assert sp.solve(tmp_path, OVERPAID, SOURCES).reason == "halmos not found on PATH"


@pytest.mark.skipif(not (shutil.which("halmos") and shutil.which("forge")),
                    reason="needs halmos and forge")
@pytest.mark.parametrize(("change", "status"), [
    ({}, sp.SOLVED),
    ({"function": "signed", "condition": "target.paid() == 7"}, sp.SOLVED),
    ({"function": "safe"}, sp.NOT_FOUND),
    ({"function": "claim", "condition": "target.owner() == attacker"}, sp.SOLVED),
    ({"function": "guarded", "condition": "target.owner() == attacker"}, sp.UNDECIDED),
    ({"function": "setFeed", "condition": "address(target.feed()) == attacker"}, sp.SOLVED),
    # Halmos reports the target's own failing assert; the replay does not agree.
    ({"function": "own", "condition": "target.paid() == 5"}, sp.UNDECIDED),
])
def test_with_the_real_tools(tmp_path, change, status):
    for name, text in {
        "foundry.toml": '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nast = true\n',
        "src/Vault.sol": SOURCE,
        "lib/forge-std/src/Test.sol": "pragma solidity ^0.8.0;\ninterface Vm { function prank(address) external; }\n"
            "contract Test {\n    Vm internal constant vm = "
            "Vm(address(uint160(uint256(keccak256('hevm cheat code')))));\n"
            "    function assertTrue(bool ok, string memory why) internal pure "
            "{ require(ok, why); }\n}\n",
    }.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    out = sp.solve(tmp_path, {**OVERPAID, **change}, SOURCES)
    if status == sp.UNDECIDED and out.status == sp.NOT_FOUND:
        return  # a Halmos that does not report the target's assert
    assert out.status == status, out.reason
    if change == {}:
        assert out.inputs["amount"] == "0x539"
