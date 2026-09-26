"""The shared state helper: body, contract context, memo, cap. (#3859)"""

from __future__ import annotations

from unittest.mock import patch

from audit_core import jev_state

SRC = """// SPDX
pragma solidity ^0.8.0;
interface IVault { function deposit(uint256 a) external; }
contract Vault is Ownable, Pausable {
    mapping(address => uint256) public balances;
    uint256 public totalAssets;
    address internal owner_;

    modifier onlyKeeper() { require(msg.sender == keeper, "k"); _; }

    function deposit(uint256 a) external whenNotPaused {
        balances[msg.sender] += a; // "{" in a comment
        totalAssets += a;
    }

    function sweep() external onlyOwner {
        payable(msg.sender).transfer(address(this).balance);
    }
}
"""


def _repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(SRC)
    return tmp_path


def test_by_line_and_by_name_agree(tmp_path):
    repo = _repo(tmp_path)
    by_name = jev_state.function_state(repo, "src/Vault.sol", "deposit")
    by_line = jev_state.function_state(repo, "src/Vault.sol", 12)
    assert by_name["function"] == by_line["function"]
    assert "totalAssets += a" in by_name["function"]
    assert "external;" not in by_name["function"]  # the interface decl has no body


def test_contract_context_lists_modifiers_and_state(tmp_path):
    st = jev_state.function_state(_repo(tmp_path), "src/Vault.sol", "sweep")
    ctx = st["contract_context"]
    assert ctx["contract"] == "Vault"
    assert "onlyKeeper" in ctx["modifiers"]
    assert any("totalAssets" in d for d in ctx["stateDeclarations"])
    assert any("balances" in d for d in ctx["stateDeclarations"])
    assert ctx["inherits"] == ["Ownable", "Pausable"]


def test_context_facts_are_carried(tmp_path):
    st = jev_state.function_state(_repo(tmp_path), "src/Vault.sol", "deposit",
                                  context={"invariant": "totalAssets == sum(balances)"})
    assert st["invariant"] == "totalAssets == sum(balances)"


def test_memo_skips_the_second_read(tmp_path):
    repo = _repo(tmp_path)
    jev_state.function_state(repo, "src/Vault.sol", "deposit")
    with patch.object(jev_state, "_read", side_effect=AssertionError("re-read")):
        again = jev_state.function_state(repo, "src/Vault.sol", "deposit")
    assert "totalAssets" in again["function"]


def test_over_cap_is_a_skip(tmp_path, monkeypatch):
    monkeypatch.setattr(jev_state, "STATE_CAP_CHARS", 50)
    st = jev_state.function_state(_repo(tmp_path), "src/Vault.sol", "deposit")
    assert st["skippedReason"] and st["function"] == ""


def test_missing_function_and_file(tmp_path):
    repo = _repo(tmp_path)
    assert jev_state.function_state(repo, "src/Vault.sol", "nope")["skippedReason"]
    assert jev_state.function_state(repo, "src/None.sol", "x")["skippedReason"]


def test_locus_state(tmp_path):
    repo = _repo(tmp_path)
    assert "sweep" in jev_state.locus_state(repo, "src/Vault.sol:17")["name"]
    assert jev_state.locus_state(repo, "src/Vault.sol#deposit")["name"] == "deposit"


def test_match_brace():
    assert jev_state.match_brace("a{b{c}d}e", 1) == 7
    assert jev_state.match_brace("a{b", 1) is None
