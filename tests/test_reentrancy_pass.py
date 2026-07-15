"""Regression tests for reentrancy_pass fixes (#1854).

Covers: comment/string stripping before matching, the broadened write regex
(``++``/``--``/``delete``/``.push``/``.pop``/member writes), the cross-function
detector gating on writes-*after*-the-external-call, whole-word ``_is_reachable``,
and the read-only detector's reachability filter.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    find_cross_function_reentrancy,
    find_read_only_reentrancy,
)


def _ro(src: str):
    return find_read_only_reentrancy([("T.sol", src)])


def _xf(src: str):
    return find_cross_function_reentrancy([("T.sol", src)])


# -- comment / string stripping (#1854: false positives) ----------------------

COMMENT_FAKE_CALL = """
contract Oracle {
    uint256 private price;
    function getPrice() external view returns (uint256) { return price; }
    function setPrice(uint256 p) external {
        // guarded by an external .call{value: 0} elsewhere
        price = p;
    }
}
"""

STRING_FAKE_CALL = """
contract Oracle {
    uint256 private price;
    function getPrice() external view returns (uint256) { return price; }
    function setPrice(uint256 p) external {
        require(p > 0, "use .call() carefully");
        price = p;
    }
}
"""

COMMENT_FAKE_CALL_XFN = """
contract Bank {
    mapping(address => uint256) public balance;
    function deposit() external {
        // never write balance after a .call{value: 0}
        balance[msg.sender] += msg.value;
    }
    function sweep(address to) external {
        balance[to] += 1;
    }
}
"""


def test_comment_call_does_not_fake_external_call():
    # A `.call{` inside a comment must not make setPrice look like it does an
    # external call, so getPrice is not a phantom read-only reentrancy.
    assert _ro(COMMENT_FAKE_CALL) == []


def test_string_literal_call_does_not_fake_external_call():
    # A `.call()` inside a string literal must not fake an external call.
    assert _ro(STRING_FAKE_CALL) == []


def test_comment_call_does_not_fake_cross_function():
    # A commented `.call{` must not create a phantom cross-function pair.
    assert _xf(COMMENT_FAKE_CALL_XFN) == []


# -- broadened write regex (#1854: false negatives) ---------------------------

DELETE_AFTER_CALL_RO = """
contract Vault {
    mapping(address => uint256) private bal;
    function balanceOf(address a) external view returns (uint256) { return bal[a]; }
    function withdraw() external {
        (bool ok,) = msg.sender.call{value: bal[msg.sender]}("");
        require(ok);
        delete bal[msg.sender];
    }
}
"""

DELETE_AFTER_CALL_XFN = """
contract Vault {
    mapping(address => uint256) private bal;
    function withdraw() external {
        (bool ok,) = msg.sender.call{value: bal[msg.sender]}("");
        require(ok);
        delete bal[msg.sender];
    }
    function reset(address a) external {
        delete bal[a];
    }
}
"""

INCREMENT_AFTER_CALL = """
contract Counter {
    uint256 private count;
    function get() external view returns (uint256) { return count; }
    function tick() external {
        (bool ok,) = msg.sender.call("");
        require(ok);
        count++;
    }
}
"""

POP_AFTER_CALL = """
contract Queue {
    uint256[] private items;
    function length() external view returns (uint256) { return items.length; }
    function drain() external {
        (bool ok,) = msg.sender.call("");
        require(ok);
        items.pop();
    }
}
"""

MEMBER_WRITE_AFTER_CALL = """
contract Lending {
    struct Position { uint256 debt; }
    Position private position;
    function debt() external view returns (uint256) { return position.debt; }
    function borrow() external {
        (bool ok,) = msg.sender.call("");
        require(ok);
        position.debt = 100;
    }
}
"""


def test_delete_after_call_flags_read_only():
    findings = _ro(DELETE_AFTER_CALL_RO)
    assert findings and findings[0].state_var == "bal"
    assert findings[0].sibling == "withdraw"


def test_delete_after_call_flags_cross_function():
    findings = _xf(DELETE_AFTER_CALL_XFN)
    assert findings and findings[0].state_var == "bal"
    assert findings[0].function == "withdraw" and findings[0].sibling == "reset"


def test_increment_after_call_flags_read_only():
    findings = _ro(INCREMENT_AFTER_CALL)
    assert findings and findings[0].state_var == "count"


def test_array_pop_after_call_flags_read_only():
    findings = _ro(POP_AFTER_CALL)
    assert findings and findings[0].state_var == "items"


def test_struct_member_write_after_call_flags_read_only():
    findings = _ro(MEMBER_WRITE_AFTER_CALL)
    assert findings and findings[0].state_var == "position"


# -- cross-function gate on writes-after-call (#1854: false positive) ---------

STRICT_CEI_CLAIM = """
contract Staking {
    mapping(address => uint256) public rewards;
    function claim() external {
        uint256 r = rewards[msg.sender];
        rewards[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: r}("");
        require(ok);
    }
    function setReward(address a, uint256 v) external {
        rewards[a] = v;
    }
}
"""

WRITE_AFTER_CALL_XFN = """
contract Bank {
    mapping(address => uint256) public balance;
    function withdraw(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external {
        balance[msg.sender] -= amount;
    }
}
"""


def test_strict_cei_claim_not_flagged_cross_function():
    # claim() writes rewards BEFORE its trailing external call (correct CEI); it
    # must not pair with setReward just because both touch `rewards`.
    assert _xf(STRICT_CEI_CLAIM) == []


def test_write_after_call_still_flags_cross_function():
    # Positive control: a genuine write-after-call still flags.
    findings = _xf(WRITE_AFTER_CALL_XFN)
    assert findings and findings[0].function == "withdraw"
    assert findings[0].sibling == "transfer" and findings[0].state_var == "balance"


# -- reachability: whole-word visibility + read-only filter (#1854) -----------

INTERNAL_PUBLICKEYHASH = """
contract Keys {
    mapping(bytes32 => uint256) private used;
    function _rotate() internal returns (bytes32 publicKeyHash) {
        (bool ok,) = msg.sender.call("");
        require(ok);
        used[publicKeyHash] = 1;
    }
    function register(bytes32 h) external {
        used[h] = 1;
    }
}
"""

INTERNAL_VIEW_HELPER = """
contract Pool {
    uint256 private _reserve;
    function _peek() internal view returns (uint256) { return _reserve; }
    function remove(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        _reserve -= amount;
    }
}
"""

PUBLIC_VIEW_GETTER = """
contract Pool {
    uint256 private _reserve;
    function reserve() public view returns (uint256) { return _reserve; }
    function remove(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        _reserve -= amount;
    }
}
"""


def test_internal_fn_with_publicKeyHash_return_not_reachable():
    # `internal returns (bytes32 publicKeyHash)` must not read as `public`, so
    # _rotate is not an externally reachable entry point and no pair is emitted.
    assert _xf(INTERNAL_PUBLICKEYHASH) == []


def test_internal_view_helper_not_flagged_read_only():
    # A private/internal view helper is not an externally reachable read-only
    # reentrancy surface.
    assert _ro(INTERNAL_VIEW_HELPER) == []


def test_public_view_getter_still_flagged():
    # Positive control: a public view getter over dirtied state is still flagged.
    findings = _ro(PUBLIC_VIEW_GETTER)
    assert findings and findings[0].function == "reserve"
    assert findings[0].state_var == "_reserve"
