"""Taint-guided constraint mining: the bound, not just the reach (#3361).

`taint.py` flags that an untrusted value reaches a state write. These hold the
deriver to emitting the precondition that write needed, and to NOT emitting one
the compiler or an explicit guard already enforces.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.taint_constraints import (
    Comparison,
    establishes,
    guard_facts,
    guarded_sites,
    mine_preconditions,
    precondition_seeds,
    solidity_is_checked,
    state_var_types,
)

HEADER = "pragma solidity ^0.8.0;\n"
LEGACY = "pragma solidity ^0.7.6;\n"


def _mine(body: str, header: str = HEADER):
    return mine_preconditions([("src/T.sol", header + body)])


def _predicates(result) -> set[str]:
    return {c.predicate for c in result.candidates}


UNCHECKED_SUB = """
contract T {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        unchecked { balances[msg.sender] -= amount; }
    }
}
"""

GUARDED_SUB = """
contract T {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        require(amount <= balances[msg.sender], "too much");
        unchecked { balances[msg.sender] -= amount; }
    }
}
"""

EARLY_REVERT_SUB = """
contract T {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        if (amount > balances[msg.sender]) revert();
        unchecked { balances[msg.sender] -= amount; }
    }
}
"""


class TestLedgerSubtraction:
    def test_unchecked_subtraction_emits_the_bound(self):
        result = _mine(UNCHECKED_SUB)
        assert "amount <= balances[msg.sender]" in _predicates(result)

    def test_a_require_guard_emits_nothing(self):
        result = _mine(GUARDED_SUB)
        assert result.candidates == ()
        assert result.guarded and "amount <= balances" in result.guarded[0].guardedBy

    def test_an_early_revert_guard_emits_nothing(self):
        result = _mine(EARLY_REVERT_SUB)
        assert result.candidates == ()

    def test_checked_arithmetic_is_itself_the_guard(self):
        body = """
contract T {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        balances[msg.sender] -= amount;
    }
}
"""
        result = _mine(body)
        assert result.candidates == ()
        assert "checked arithmetic" in result.guarded[0].guardedBy

    def test_a_pre_0_8_target_has_no_compiler_guard(self):
        body = """
contract T {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        balances[msg.sender] -= amount;
    }
}
"""
        result = _mine(body, LEGACY)
        assert "amount <= balances[msg.sender]" in _predicates(result)

    def test_the_desugared_form_is_recognised(self):
        body = """
contract T {
    uint256 public total;
    function take(uint256 amount) external {
        unchecked { total = total - amount; }
    }
}
"""
        assert "amount <= total" in _predicates(_mine(body))

    def test_an_untainted_subtraction_is_not_reported(self):
        body = """
contract T {
    uint256 public total;
    function drain() external { unchecked { total = total - 1; } }
}
"""
        assert _mine(body).candidates == ()

    def test_the_seed_is_a_candidate_and_never_verified(self):
        seeds = precondition_seeds([("src/T.sol", HEADER + UNCHECKED_SUB)])
        assert seeds
        for seed in seeds:
            assert seed["verified"] is False
            assert seed["confidence"] == "low"
            assert seed["source"] == "taint-constraint-mining"


INDEXED = """
contract T {
    uint256[] public queue;
    mapping(uint256 => uint256) public book;
    function poke(uint256 idx, uint256 v) external {
        assembly { }
        queue[idx] = v;
    }
    function write(uint256 key, uint256 v) external { book[key] = v; }
}
"""


class TestIndexBound:
    def test_a_tainted_array_index_emits_a_length_bound(self):
        assert "idx < queue.length" in _predicates(_mine(INDEXED))

    def test_a_mapping_key_needs_no_bound(self):
        result = _mine(INDEXED)
        assert not any("book" in p for p in _predicates(result))
        assert not any("book" in c.predicate for c in result.guarded)

    def test_solidity_bounds_checking_is_itself_the_guard(self):
        body = """
contract T {
    uint256[] public queue;
    function poke(uint256 idx, uint256 v) external { queue[idx] = v; }
}
"""
        result = _mine(body)
        assert result.candidates == ()
        assert "bounds-check" in result.guarded[0].guardedBy

    def test_an_explicit_length_guard_emits_nothing(self):
        body = """
contract T {
    uint256[] public queue;
    function poke(uint256 idx, uint256 v) external {
        require(idx < queue.length, "oob");
        unchecked { queue[idx] = v; }
    }
}
"""
        assert _mine(body).candidates == ()


DEADLINE = """
contract T {
    uint256 public last;
    function fill(uint256 deadline, uint256 amount) external { last = amount; }
}
"""

DEADLINE_GUARDED = """
contract T {
    uint256 public last;
    function fill(uint256 deadline, uint256 amount) external {
        require(block.timestamp <= deadline, "expired");
        last = amount;
    }
}
"""


class TestFreshness:
    def test_a_caller_supplied_expiry_emits_a_freshness_bound(self):
        assert "block.timestamp <= deadline" in _predicates(_mine(DEADLINE))

    def test_a_checked_expiry_emits_nothing(self):
        assert _mine(DEADLINE_GUARDED).candidates == ()

    def test_one_bound_per_function_not_per_write(self):
        body = """
contract T {
    uint256 public a;
    uint256 public b;
    function fill(uint256 deadline, uint256 v) external { a = v; b = v; }
}
"""
        result = _mine(body)
        freshness = [c for c in result.candidates if c.kind == "freshness"]
        assert len(freshness) == 1


class TestGuardModel:
    def test_a_conjunction_establishes_both_halves(self):
        facts = guard_facts("a <= b && c > 0")
        assert Comparison("a", "<=", "b") in facts
        assert Comparison("c", ">", "0") in facts

    def test_a_negated_disjunction_becomes_a_conjunction(self):
        facts = guard_facts("a > b || c < 0", negated=True)
        assert Comparison("a", "<=", "b") in facts
        assert Comparison("c", ">=", "0") in facts

    def test_a_mirrored_guard_establishes_the_bound(self):
        assert establishes([Comparison("b", ">=", "a")], "a", "<=", "b")

    def test_a_strictly_stronger_guard_establishes_the_bound(self):
        assert establishes([Comparison("a", "<", "b")], "a", "<=", "b")

    def test_a_weaker_guard_does_not(self):
        assert not establishes([Comparison("a", "<=", "b")], "a", "<", "b")

    def test_an_unparseable_guard_establishes_nothing(self):
        # The discipline: undecidable resolves to EMIT, never to suppress.
        assert guard_facts("someOpaqueHelper(a, b)") == []

    def test_an_if_condition_dominates_only_its_own_block(self):
        body = """{
            if (a <= b) { x = 1; }
            y = 2;
        }"""
        sites = guarded_sites(body)
        inner = next(s for s in sites if s.statement.startswith("x ="))
        outer = next(s for s in sites if s.statement.startswith("y ="))
        assert Comparison("a", "<=", "b") in inner.guards
        assert Comparison("a", "<=", "b") not in outer.guards

    def test_unchecked_is_tracked_through_the_walk(self):
        sites = guarded_sites("{ unchecked { x = 1; } y = 2; }")
        assert next(s for s in sites if s.statement.startswith("x =")).unchecked
        assert not next(s for s in sites if s.statement.startswith("y =")).unchecked


class TestSourceModel:
    def test_state_var_types_distinguish_mapping_from_array(self):
        types = state_var_types(HEADER + INDEXED)
        assert types["queue"].endswith("]")
        assert types["book"].startswith("mapping")

    def test_a_pragma_admitting_pre_0_8_is_not_checked(self):
        assert solidity_is_checked(HEADER) is True
        assert solidity_is_checked(LEGACY) is False
        assert solidity_is_checked(">=0.7.0 <0.9.0") is False
        assert solidity_is_checked("") is False


class TestDegradation:
    def test_no_source_is_skipped_not_empty(self):
        result = mine_preconditions([])
        assert result.status == "skipped"
        assert result.skippedReason

    def test_guarded_bounds_are_reported_not_dropped(self):
        payload = _mine(GUARDED_SUB).to_dict()
        assert payload["guarded"]
        assert payload["candidates"] == []
        assert "not a finding" in payload["notes"]
