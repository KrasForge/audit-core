"""Regression tests for reentrancy_pass fixes (#1854, #2602, #2603).

Covers: comment/string stripping before matching, the broadened write regex
(``++``/``--``/``delete``/``.push``/``.pop``/member writes), the cross-function
detector gating on writes-*after*-the-external-call, whole-word ``_is_reachable``,
the read-only detector's reachability filter, graph facts being additive rather
than authoritative, and nested (2-D) mapping writes.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    find_cross_function_reentrancy,
    find_read_only_reentrancy,
    graph_facts_from_artefact,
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


# -- graph facts are additive, not authoritative (#2602) ----------------------

LOWLEVEL_CALL_MISSED_BY_GRAPH = """
contract Vault {
    mapping(address => uint256) public balance;
    function balanceOf(address a) external view returns (uint256) {
        return balance[a];
    }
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

# A realistic partial call graph: it resolved an unrelated interface call but not
# withdraw's low-level `.call`, which graph builders routinely cannot attribute.
PARTIAL_GRAPH = {
    "callGraph": {
        "externalCalls": [{"fromFunction": "Vault.notifyKeeper"}],
        "sinks": [],
        "cycles": [],
    }
}


def test_partial_graph_does_not_suppress_source_visible_external_call():
    # A call graph that missed withdraw's low-level `.call` was treated as
    # authoritative, so the graph-backed CLI/MCP path silently dropped the
    # cross-function pair the offline path reports — a pipeline run showed the
    # auditor fewer findings than running the detector on its own. (#2602)
    facts = graph_facts_from_artefact(PARTIAL_GRAPH)
    findings = find_cross_function_reentrancy(
        [("Vault.sol", LOWLEVEL_CALL_MISSED_BY_GRAPH)], facts)
    assert [(f.function, f.sibling, f.state_var) for f in findings] == [
        ("withdraw", "transfer", "balance")]


def test_both_detectors_agree_on_a_lowlevel_call_under_graph_facts():
    # The read-only detector checks the source first and always fired here, so
    # the two detectors disagreed about whether withdraw calls out at all: one
    # reported the callback, the other said the code was clean. (#2602)
    sources = [("Vault.sol", LOWLEVEL_CALL_MISSED_BY_GRAPH)]
    facts = graph_facts_from_artefact(PARTIAL_GRAPH)
    assert find_read_only_reentrancy(sources, facts)
    assert (find_cross_function_reentrancy(sources, facts)
            == find_cross_function_reentrancy(sources))


# -- nested (2-D) mapping writes (#2603) --------------------------------------

NESTED_MAPPING_WRITE_RO = """
contract Token {
    mapping(address => mapping(address => uint256)) private allowed;
    function allowance(address o, address s) external view returns (uint256) {
        return allowed[o][s];
    }
    function settle(address o, address s, uint256 v) external {
        (bool ok,) = msg.sender.call("");
        require(ok);
        allowed[o][s] = v;
    }
}
"""

NESTED_MAPPING_WRITE_XFN = """
contract Chef {
    mapping(uint256 => mapping(address => uint256)) public userAmount;
    function withdraw(uint256 pid, uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        userAmount[pid][msg.sender] -= amount;
    }
    function emergencyWithdraw(uint256 pid) external {
        userAmount[pid][msg.sender] = 0;
    }
}
"""

NESTED_ARRAY_PUSH = """
contract Book {
    mapping(uint256 => mapping(address => uint256[])) private lots;
    function lotCount(uint256 pid, address u) external view returns (uint256) {
        return lots[pid][u].length;
    }
    function open(uint256 pid, uint256 size) external {
        (bool ok,) = msg.sender.call("");
        require(ok);
        lots[pid][msg.sender].push(size);
    }
}
"""

NESTED_STRICT_CEI = """
contract Chef {
    mapping(uint256 => mapping(address => uint256)) public userAmount;
    function harvest(uint256 pid) external {
        uint256 amt = userAmount[pid][msg.sender];
        userAmount[pid][msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok && userAmount[pid][msg.sender] == 0);
    }
    function set(uint256 pid, address u, uint256 v) external {
        userAmount[pid][u] = v;
    }
}
"""


def test_nested_mapping_write_after_call_flags_read_only():
    # `allowed[o][s] = v` after an external call was not recognised as a state
    # write at all — only one `[...]` index was allowed — so a getter over a 2-D
    # allowance mapping read mid-callback went unreported. (#2603)
    findings = _ro(NESTED_MAPPING_WRITE_RO)
    assert findings and findings[0].state_var == "allowed"
    assert findings[0].function == "allowance" and findings[0].sibling == "settle"


def test_nested_mapping_write_after_call_flags_cross_function():
    # `userAmount[pid][msg.sender] -= amount` is the write shape of every
    # MasterChef-style staking pool; missing it hid the classic cross-function
    # reentrancy between withdraw and emergencyWithdraw. (#2603)
    findings = _xf(NESTED_MAPPING_WRITE_XFN)
    assert findings and findings[0].state_var == "userAmount"
    assert findings[0].function == "withdraw"
    assert findings[0].sibling == "emergencyWithdraw"


def test_nested_index_array_push_after_call_flags_read_only():
    # The `.push`/`.pop` alternative allowed one index too, so a push onto an
    # array reached through two mapping keys read as a non-write. (#2603)
    findings = _ro(NESTED_ARRAY_PUSH)
    assert findings and findings[0].state_var == "lots"


def test_nested_mapping_read_after_call_is_not_a_write():
    # Negative control for the repeated-index regex: harvest writes the 2-D
    # mapping BEFORE its call and only compares it afterwards, so `==` must not
    # read as an assignment and pair it with set(). (#2603)
    assert _xf(NESTED_STRICT_CEI) == []
