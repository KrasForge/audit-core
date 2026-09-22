"""Golden fixtures and wiring tests for the EIP-7702 scan pass (#543)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.eip7702_scan import find_eip7702_issues

# Bad: broken is-EOA check, unprotected delegation init, non-namespaced storage.
BAD = """
contract Delegate7702 {
    address owner;
    uint256 balance;
    function initialize(address _owner) external { owner = _owner; }
    function onlyHuman() external {
        require(tx.origin == msg.sender, "no contracts");
    }
    function guard(address a) internal view returns (bool) { return !isContract(a); }
}
"""

# Good: guarded init, namespaced storage, real caller check. The initialiser is
# gated by a real caller check (msg.sender == address(this)) — an OZ
# `initializer` modifier alone is NOT enough, it only blocks re-init. (#1025)
GOOD = """
contract Delegate7702Safe {
    /// @dev delegation target with ERC-7201 namespaced storage
    /// @custom:storage-location erc7201:my.delegate.storage
    bytes32 private constant SLOT = keccak256("erc7201:my.delegate.storage");
    function initialize(address _owner) external initializer {
        require(msg.sender == address(this), "only self");
    }
    function auth() external { require(msg.sender == owner); }
}
"""

# Bad: `initialize` is guarded ONLY by the OZ `initializer` modifier, which
# blocks a second init but not the first attacker call — front-runnable after a
# 7702 delegation. Must still fire `unprotected-delegation-init`. (#1025)
INITIALIZER_ONLY = """
contract Delegate7702InitOnly {
    address owner;
    function initialize(address _owner) external initializer { owner = _owner; }
    function delegateThing() external {}
}
"""

# Bad: fixed-slot state vars plus a role keccak (keccak256("ADMIN")) — a bare
# keccak is not ERC-7201 namespaced storage, so `redelegation-storage-collision`
# must still fire. (#1069)
ROLE_KECCAK = """
contract Delegate7702Roles {
    address owner;
    uint256 balance;
    bytes32 constant ADMIN_ROLE = keccak256("ADMIN");
    function delegateThing() external {}
    function initialize(address o) external {
        require(msg.sender == address(this));
        owner = o;
    }
}
"""

# The extcodesize idiom, still a broken EOA check.
EXTCODESIZE = """
contract C {
    function isEOA(address a) internal view returns (bool) {
        uint256 size;
        assembly { size := extcodesize(a) }
        return size == 0;
    }
    function delegateThing() external {}
}
"""

# Not delegation-related and no EOA idiom.
CLEAN = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""

# Bad: ERC-7914 transferFromNative pulls native ETH without decrementing a
# per-spender allowance — a standing/unbounded native allowance.
BAD_7914 = """
contract Native7914 {
    mapping(address => mapping(address => uint256)) public nativeAllowance;
    function transferFromNative(address from, address to, uint256 amount)
        external returns (bool)
    {
        (bool ok, ) = to.call{value: amount}("");
        return ok;
    }
}
"""

# Good: transferFromNative decrements the per-spender native allowance.
GOOD_7914 = """
contract Native7914Safe {
    mapping(address => mapping(address => uint256)) public nativeAllowance;
    function transferFromNative(address from, address to, uint256 amount)
        external returns (bool)
    {
        nativeAllowance[from][msg.sender] -= amount;
        (bool ok, ) = to.call{value: amount}("");
        return ok;
    }
}
"""


# Ordinary ERC20Votes / governance contract: `delegate` and `authorize` are
# voting / access-control terms, NOT EIP-7702 delegation. The over-broad scope
# regex used to drag this into 7702 scope and fire a High
# `unprotected-delegation-init` on its plain `initialize()` plus a
# `redelegation-storage-collision` on its state vars. With scope gated on real
# 7702 signals it must be completely quiet. (#1883)
ERC20_VOTES = """
contract MyVotesToken {
    mapping(address => address) private _delegates;
    address public admin;
    function initialize(address a) external { admin = a; }
    function delegate(address delegatee) public {
        _delegate(msg.sender, delegatee);
    }
    function authorizeOperator(address op) external { operators[op] = true; }
}
"""

# The broken-EOA idiom appears ONLY inside a comment (and a string literal), so
# after comment/string stripping it must NOT fire `broken-eoa-check`; there is
# also no live 7702 marker, so nothing else may fire. (#1883)
COMMENT_ONLY_EOA = """
contract Note {
    // don't use tx.origin == msg.sender or isContract(a) to gate EOAs under 7702
    string constant DOC = "extcodesize(a) == 0 is not an EOA check";
    function foo(address a) external { data[a] = 1; }
}
"""

# Genuine 7702 scope reached via a real signal (`setCode`) with no `7702`
# literal — the unguarded initialiser must still fire
# `unprotected-delegation-init`. (#1883)
REAL_7702_SIGNAL = """
contract DelegateTarget {
    address owner;
    function setCode(bytes calldata code) external {}
    function initialize(address o) external { owner = o; }
}
"""


# A stateless EIP-7702 batch-executor delegate: it declares NO storage at all.
# `address to;` / `uint256 value;` / `bytes data;` are members of `struct Call`
# and `uint256 total` / `uint256 i` are function locals. The file-wide
# `^\s*`-anchored state-var regex matched all of them, so
# `redelegation-storage-collision` fired on a delegate that cannot collide with
# a prior delegate's slots — a pure false alarm on the single most common 7702
# target shape. (#2613)
STATELESS_BATCH_7702 = """
contract Batch7702 {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }
    function setCode(bytes calldata code) external {}
    function execute(Call[] calldata calls) external {
        require(msg.sender == address(this), "only self");
        uint256 total;
        for (uint256 i; i < calls.length; i++) {
            (bool ok, ) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            require(ok, "call failed");
        }
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_eip7702_issues([("D.sol", src)])}


def test_broken_eoa_check_txorigin_flagged():
    assert "broken-eoa-check" in _shapes(BAD)


def test_broken_eoa_check_extcodesize_flagged():
    assert "broken-eoa-check" in _shapes(EXTCODESIZE)


def test_unprotected_delegation_init_flagged():
    assert "unprotected-delegation-init" in _shapes(BAD)


def test_redelegation_storage_collision_flagged():
    assert "redelegation-storage-collision" in _shapes(BAD)


def test_good_delegate_quiet():
    assert _shapes(GOOD) == set()


def test_initializer_only_init_flagged():
    # OZ `initializer` alone is not a caller check — the first call is still
    # front-runnable after delegation. (#1025)
    assert "unprotected-delegation-init" in _shapes(INITIALIZER_ONLY)


def test_role_keccak_not_namespaced_storage():
    # A bare keccak256("ADMIN") role hash must not be mistaken for ERC-7201
    # namespaced storage; the fixed-slot collision must still fire. (#1069)
    assert "redelegation-storage-collision" in _shapes(ROLE_KECCAK)


def test_clean_contract_quiet():
    assert _shapes(CLEAN) == set()


def test_erc7914_standing_native_allowance_flagged():
    assert "erc7914-standing-native-allowance" in _shapes(BAD_7914)


def test_erc7914_bounded_allowance_quiet():
    assert "erc7914-standing-native-allowance" not in _shapes(GOOD_7914)


def test_erc20votes_not_pulled_into_7702_scope():
    # Bare `delegate`/`authorize` must not scope an ordinary voting/AC contract
    # into 7702; no delegation-init or storage-collision FP may fire. (#1883)
    assert _shapes(ERC20_VOTES) == set()


def test_comment_only_broken_eoa_ignored():
    # An EOA idiom living only in a comment/string must not fire after
    # comment+string stripping. (#1883)
    assert _shapes(COMMENT_ONLY_EOA) == set()


def test_real_7702_signal_still_in_scope():
    # A real 7702 marker (`setCode`) with no `7702` literal must still put the
    # file in delegation scope so the unguarded init is flagged. (#1883)
    assert "unprotected-delegation-init" in _shapes(REAL_7702_SIGNAL)


def test_stateless_delegate_no_storage_collision():
    # A stateless 7702 batch executor declares no storage — its only type names
    # are struct members and function locals. Reporting a re-delegation slot
    # collision there is a false alarm an auditor pays for. (#2613)
    assert "redelegation-storage-collision" not in _shapes(STATELESS_BATCH_7702)
    assert _shapes(STATELESS_BATCH_7702) == set()


def test_real_state_var_still_collides_at_correct_line():
    # Blanking nested blocks must preserve offsets: a genuine contract-level
    # state variable still fires, anchored to its own line. (#2613)
    issues = [i for i in find_eip7702_issues([("D.sol", REAL_7702_SIGNAL)])
              if i.shape == "redelegation-storage-collision"]
    assert len(issues) == 1
    assert REAL_7702_SIGNAL.splitlines()[issues[0].line - 1].strip() \
        == "address owner;"


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Delegate.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "eip7702-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "eip7702-scan")
    assert any(f["detector"] == "broken-eoa-check" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import eip7702_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(eip7702_scan(str(repo), str(out)))
    assert any(r["tool"] == "eip7702-scan" for r in payload["runs"])


# -- polarity: existence checks are not broken EOA checks (#3712) -------------
# `broken-eoa-check` matched `isContract(` / `extcodesize(` as bare tokens, with
# no test of what the enclosing expression concludes. Every affirmative
# code-*existence* check therefore drew a medium finding whose rationale claimed
# the check proves the address is a plain EOA and that the address is the
# caller — both false of it. On DeltaPrime v1.1.0 that was all five findings:
# OZ ERC1967 `_setImplementation`, the EIP-2535 `enforceHasContractCode`, and
# three `require(Address.isContract(<config address>))`. 7702 breaks only the
# *no-code* direction.
EXISTENCE_CHECKS = """
contract Existence {
    function a(address x) external { require(Address.isContract(x), "must be contract"); }
    function b(address x) external { require(x.code.length > 0, "must be contract"); }
    function c(address x) external {
        uint256 s;
        assembly { s := extcodesize(x) }
        require(s > 0, "must be contract");
    }
    function d(address x) external { if (!Address.isContract(x)) revert NotAContract(x); }
}
"""

# The genuine no-code gates, in the same spellings. These must keep firing.
EOA_GATES = """
contract Gates {
    function a(address x) external { require(!Address.isContract(x), "EOA only"); }
    function b(address x) external { require(x.code.length == 0, "EOA only"); }
    function c(address x) external {
        uint256 s;
        assembly { s := extcodesize(x) }
        require(s == 0, "EOA only");
    }
}
"""

# An affirmative check *above* a genuine gate in one file. `rx.search` took only
# the first match per idiom, so the existence check both fabricated a finding and
# hid the real gate below it — the shape of DeltaPrime's Pool.sol.
AFFIRMATIVE_THEN_GATE = """
contract Mixed {
    function setup(address impl) external { require(Address.isContract(impl), "must be contract"); }
    function claim(address who) external { require(!Address.isContract(who), "EOA only"); }
}
"""


def test_code_existence_checks_are_not_broken_eoa_checks():
    """`require(isContract(x))` / `size > 0` / `if (!isContract) revert`. (#3712)"""
    assert "broken-eoa-check" not in _shapes(EXISTENCE_CHECKS)


def test_no_code_gates_still_flagged_in_every_spelling():
    """The qualified, member-length and capture-then-compare forms. (#3712)"""
    issues = [i for i in find_eip7702_issues([("G.sol", EOA_GATES)])
              if i.shape == "broken-eoa-check"]
    assert {i.line for i in issues} == {3, 4, 7}


def test_affirmative_match_no_longer_masks_a_later_gate():
    """First match *of the right polarity* wins, not first match. (#3712)"""
    issues = [i for i in find_eip7702_issues([("M.sol", AFFIRMATIVE_THEN_GATE)])
              if i.shape == "broken-eoa-check"]
    assert [i.line for i in issues] == [4]


def test_broken_eoa_rationale_does_not_claim_the_operand_is_the_caller():
    """The old text asserted "the caller" for a plain address operand. (#3712)"""
    issue = next(i for i in find_eip7702_issues([("G.sol", EOA_GATES)])
                 if i.shape == "broken-eoa-check")
    assert "the caller is a plain EOA" not in issue.rationale
