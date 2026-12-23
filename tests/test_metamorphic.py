"""Metamorphic relations — split-equivalence. (#3303)

Two halves are tested with equal weight. The relation must *fire* on code whose
per-call math favours one path, and it must *not* fire on the documented
legitimate exceptions — a minimum on the amount, or a tiered fee. A relation that
fires on correct code is worse than no relation, which is why the exceptions get
as many tests as the detection.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p5_dynamic_analysis.metamorphic import (
    ENABLED_BY_DEFAULT,
    IMPLEMENTED,
    RELATIONS,
    applicability_report,
    derive_accrual_relations,
    derive_order_relations,
    derive_relations,
    derive_replay_relations,
    derive_split_relations,
    find_accrual_candidates,
    find_candidates,
    find_order_candidates,
    find_replay_candidates,
    find_split_candidates,
    generate_metamorphic_suite,
    order_relation,
    parse_violations,
    replay_relation,
    run_metamorphic,
    run_metamorphic_harness,
    split_relation,
)

ROUNDING = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract RoundingVault {
    mapping(address => uint256) public credited;

    function deposit(uint256 amount) external {
        uint256 fee = amount * 3 / 1000;
        credited[msg.sender] += amount - fee;
    }
}
"""

EXACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract ExactVault {
    mapping(address => uint256) public credited;

    function deposit(uint256 amount) external {
        credited[msg.sender] += amount;
    }
}
"""

WITH_MINIMUM = """\
pragma solidity ^0.8.13;
contract MinVault {
    mapping(address => uint256) public credited;
    function deposit(uint256 amount) external {
        require(amount >= 1e18, "min");
        credited[msg.sender] += amount;
    }
}
"""

WITH_TIER = """\
pragma solidity ^0.8.13;
contract TieredVault {
    mapping(address => uint256) public credited;
    function deposit(uint256 amount) external {
        uint256 fee = 50;
        if (amount > 1e21) { fee = 10; }
        credited[msg.sender] += amount - (amount * fee / 10000);
    }
}
"""

NO_LEDGER = """\
pragma solidity ^0.8.13;
contract Emitter {
    event Deposited(uint256 amount);
    function deposit(uint256 amount) external { emit Deposited(amount); }
}
"""

# ── order-independence fixtures (#3358) ─────────────────────────────────
#
# The bug shape: a rebate measured against a shared total that the *other*
# deposit moves. Two deposits by two distinct actors are supposed to be
# independent, and here the total credited depends on which one ran first — so
# whoever orders the block picks who is paid.
ORDER_SENSITIVE = """\
pragma solidity ^0.8.13;
contract FeeVault {
    mapping(address => uint256) public credited;
    uint256 public totalCredited;
    uint256 public feePool = 1000 ether;

    function deposit(uint256 amount) external {
        uint256 rebate = feePool * amount / (totalCredited + amount);
        totalCredited += amount;
        credited[msg.sender] += amount + rebate;
    }
}
"""

ORDER_INSENSITIVE = """\
pragma solidity ^0.8.13;
contract PlainVault {
    mapping(address => uint256) public credited;
    uint256 public totalDeposited;

    function deposit(uint256 amount) external {
        totalDeposited += amount;
        credited[msg.sender] += amount;
    }
}
"""

PRICE_MOVING = """\
pragma solidity ^0.8.13;
contract Pool {
    mapping(address => uint256) public credited;
    uint256 public reserveIn;

    function swap(uint256 amount) external {
        reserveIn += amount;
        credited[msg.sender] += amount;
    }
}
"""

RATE_UPDATING = """\
pragma solidity ^0.8.13;
contract Lender {
    mapping(address => uint256) public credited;
    uint256 public borrowIndex;

    function supply(uint256 amount) external {
        borrowIndex = borrowIndex + 1;
        credited[msg.sender] += amount;
    }
}
"""

BOOTSTRAP = """\
pragma solidity ^0.8.13;
contract Seeded {
    mapping(address => uint256) public credited;
    uint256 public totalShares;

    function deposit(uint256 amount) external {
        if (totalShares == 0) { totalShares = 1; }
        credited[msg.sender] += amount;
    }
}
"""

CAPPED = """\
pragma solidity ^0.8.13;
contract Capped {
    mapping(address => uint256) public credited;
    uint256 public totalDeposited;
    uint256 public maxTotalDeposit = 100 ether;

    function deposit(uint256 amount) external {
        require(totalDeposited + amount <= maxTotalDeposit, "cap");
        totalDeposited += amount;
        credited[msg.sender] += amount;
    }
}
"""

RECIPIENT_KEYED = """\
pragma solidity ^0.8.13;
contract Router {
    mapping(address => uint256) public credited;
    function deposit(address to, uint256 amount) external {
        credited[to] += amount;
    }
}
"""

# ── replay-idempotence fixtures (#3359) ─────────────────────────────────
#
# The marker is written and never checked: the double-claim shape.
REPLAY_UNGUARDED = """\
pragma solidity ^0.8.13;
contract Airdrop {
    mapping(address => uint256) public credited;
    mapping(address => bool) public claimed;

    function claim(uint256 amount) external {
        claimed[msg.sender] = true;
        credited[msg.sender] += amount;
    }
}
"""

#: A consume-once op with NO parameters, which is the ordinary shape for one
#: (`claim()`, `redeem()`) and the one the encode emitter could not spell. (#3689)
REPLAY_NO_ARGS = """\
pragma solidity ^0.8.13;
contract NoArgAirdrop {
    mapping(address => uint256) public credited;
    mapping(address => bool) public claimed;

    function claim() external {
        claimed[msg.sender] = true;
        credited[msg.sender] += 100;
    }
}
"""

REPLAY_GUARDED = """\
pragma solidity ^0.8.13;
contract SafeAirdrop {
    mapping(address => uint256) public credited;
    mapping(address => bool) public claimed;

    function claim(uint256 amount) external {
        require(!claimed[msg.sender], "claimed");
        claimed[msg.sender] = true;
        credited[msg.sender] += amount;
    }
}
"""

REPEATABLE = """\
pragma solidity ^0.8.13;
contract Repeatable {
    mapping(address => uint256) public credited;
    function deposit(uint256 amount) external {
        credited[msg.sender] += amount;
    }
}
"""

TOGGLED_MARKER = """\
pragma solidity ^0.8.13;
contract Refundable {
    mapping(address => uint256) public credited;
    mapping(address => bool) public claimed;

    function claim(uint256 amount, bool refund) external {
        claimed[msg.sender] = true;
        credited[msg.sender] += amount;
        if (refund) {
            claimed[msg.sender] = false;
            credited[msg.sender] -= amount;
        }
    }
}
"""

ADMIN_MARKER = """\
pragma solidity ^0.8.13;
contract Settlement {
    mapping(address => uint256) public credited;
    mapping(address => bool) public processed;

    function settle(uint256 amount) external onlyOwner {
        processed[msg.sender] = true;
        credited[msg.sender] += amount;
    }
}
"""

PAUSE_FLAG = """\
pragma solidity ^0.8.13;
contract Pausable {
    mapping(address => uint256) public credited;
    mapping(address => bool) public paused;

    function deposit(uint256 amount) external {
        paused[msg.sender] = true;
        credited[msg.sender] += amount;
        paused[msg.sender] = false;
    }
}
"""

MARKER_NO_LEDGER = """\
pragma solidity ^0.8.13;
contract Inbox {
    mapping(bytes32 => bool) public processed;
    event Delivered(bytes32 id);

    function deliver(bytes32 id) external {
        processed[id] = true;
        emit Delivered(id);
    }
}
"""

LIFECYCLE_MARKER = """\
pragma solidity ^0.8.13;
contract Escrow {
    enum Status { Pending, Completed }
    mapping(address => uint256) public credited;
    mapping(bytes32 => Status) public statusOf;

    function fulfill(bytes32 id, uint256 amount) external {
        statusOf[id] = Status.Completed;
        credited[msg.sender] += amount;
    }
}
"""

STATE_MACHINE = {
    "machines": [{
        "enumName": "Status",
        "terminalStates": ["Completed"],
        "transitions": [{"function": "fulfill", "toState": "Completed"}],
    }],
}


class TestPrecondition:
    def test_selects_an_amount_that_reaches_a_ledger(self) -> None:
        cands, _ = find_split_candidates(EXACT)
        assert [c.function for c in cands] == ["deposit"]
        assert cands[0].amount_param == "amount"
        assert cands[0].ledger == "credited"

    def test_an_amount_that_reaches_no_ledger_is_not_a_candidate(self) -> None:
        """Nothing whose split could differ — the relation has no subject."""
        cands, rejections = find_split_candidates(NO_LEDGER)
        assert cands == []
        assert rejections == []

    def test_a_view_function_is_not_a_candidate(self) -> None:
        src = EXACT.replace("external {", "external view {")
        assert find_split_candidates(src)[0] == []

    def test_precondition_is_recorded_on_the_relation(self) -> None:
        rel = split_relation(find_split_candidates(EXACT)[0][0])
        assert "credited" in rel.precondition
        assert "no minimum" in rel.precondition


class TestDocumentedExceptions:
    def test_a_minimum_refuses_the_relation(self) -> None:
        """`deposit(1) x N` reverts under a minimum, and that is the protocol
        working as designed — not a divergence."""
        cands, rejections = find_split_candidates(WITH_MINIMUM)
        assert cands == []
        assert len(rejections) == 1
        assert "minimum" in rejections[0].reason
        assert "amount >= 1e18" in rejections[0].evidence

    def test_a_tiered_fee_refuses_the_relation(self) -> None:
        """The per-unit cost depends on the op size, so splitting legitimately
        changes the total."""
        cands, rejections = find_split_candidates(WITH_TIER)
        assert cands == []
        assert len(rejections) == 1
        assert "tiered" in rejections[0].reason

    def test_a_rejection_carries_the_source_that_decided_it(self) -> None:
        for src in (WITH_MINIMUM, WITH_TIER):
            _, rejections = find_split_candidates(src)
            assert rejections[0].evidence.strip()


class TestSpecIRExpression:
    def test_the_relation_is_a_ground_specir_term(self) -> None:
        """The acceptance bar: expressed as a SpecIR ground term and lowered, not
        hand-written Solidity."""
        rel = split_relation(find_split_candidates(EXACT)[0][0])
        assert "bulkTotal" in rel.pretty_term
        assert "splitTotal" in rel.pretty_term

    def test_the_term_lowers_to_a_foundry_assertion(self) -> None:
        rel = split_relation(find_split_candidates(EXACT)[0][0])
        assert rel.expression.startswith("assert(")
        assert "==" in rel.expression

    def test_handler_accessors_are_emitted_for_both_runs(self) -> None:
        rel = split_relation(find_split_candidates(EXACT)[0][0])
        joined = "\n".join(rel.handler_accessors)
        assert "bulkTotal" in joined and "splitTotal" in joined


class TestOrderIndependencePrecondition:
    """The selection problem IS the relation. (#3358)"""

    def test_a_sender_keyed_credit_selects(self) -> None:
        cands, _ = find_order_candidates(ORDER_SENSITIVE)
        assert [c.function for c in cands] == ["deposit"]
        assert cands[0].ledger == "credited"

    def test_a_recipient_keyed_credit_does_not_select(self) -> None:
        """Two callers can pass the same `to`, so the slots are not disjoint and
        the ops were never independent."""
        assert find_order_candidates(RECIPIENT_KEYED)[0] == []
        # …while split-equivalence, which needs no disjointness, still applies.
        assert [c.function for c in find_split_candidates(RECIPIENT_KEYED)[0]] == [
            "deposit",
        ]

    def test_a_credit_that_does_not_carry_the_amount_does_not_select(self) -> None:
        src = ORDER_INSENSITIVE.replace(
            "credited[msg.sender] += amount;", "credited[msg.sender] += 1;",
        )
        assert find_order_candidates(src)[0] == []

    def test_a_ledger_with_no_getter_does_not_select(self) -> None:
        """The suite reads the ledger from outside the contract, so a private
        mapping would emit a suite that does not compile — and "did not
        compile" is reported as "not run", the most expensive way to learn the
        precondition was too loose."""
        src = ORDER_INSENSITIVE.replace(
            "mapping(address => uint256) public credited;",
            "mapping(address => uint256) private credited;",
        )
        assert find_order_candidates(src)[0] == []

    @pytest.mark.parametrize(
        ("source", "phrase"),
        [
            (PRICE_MOVING, "price"),
            (RATE_UPDATING, "accrual rate or index"),
            (BOOTSTRAP, "first-caller bootstrap"),
            (CAPPED, "capacity cap"),
        ],
    )
    def test_a_legitimate_ordering_dependency_is_refused(
        self, source: str, phrase: str,
    ) -> None:
        """Firing on these is worse than not shipping the relation."""
        cands, rejections = find_order_candidates(source)
        assert cands == []
        assert len(rejections) == 1
        assert phrase in rejections[0].reason
        assert rejections[0].relation == "order-independence"
        assert rejections[0].evidence.strip()

    def test_a_word_that_merely_contains_rate_is_not_an_accrual_update(
        self,
    ) -> None:
        """`generatedFee` contains `rate`. Refusing it is safe but tells the
        reader something untrue about why the relation was not instantiated."""
        src = ORDER_INSENSITIVE.replace(
            "totalDeposited += amount;",
            "uint256 generatedFee = 0; generatedFee = amount / 100; "
            "totalDeposited += amount - generatedFee;",
        )
        cands, rejections = find_order_candidates(src)
        assert [c.function for c in cands] == ["deposit"]
        assert rejections == []

    def test_a_local_declaration_is_not_read_as_an_accrual_index(self) -> None:
        """`uint256 index = …;` declares a local and updates nothing, and
        refusing it as "the op updates an accrual index" is a true refusal for a
        false reason."""
        src = ORDER_INSENSITIVE.replace(
            "totalDeposited += amount;",
            "uint256 index = totalDeposited; totalDeposited += index - index "
            "+ amount;",
        )
        cands, rejections = find_order_candidates(src)
        assert [c.function for c in cands] == ["deposit"]
        assert rejections == []


class TestOrderIndependenceRelation:
    def test_the_relation_is_a_ground_specir_term(self) -> None:
        rel = order_relation(find_order_candidates(ORDER_INSENSITIVE)[0][0])
        assert "orderABTotal" in rel.pretty_term
        assert "orderBATotal" in rel.pretty_term
        assert rel.expression.startswith("assert(")

    def test_an_exact_credit_path_asserts_equality(self) -> None:
        rel = order_relation(find_order_candidates(ORDER_INSENSITIVE)[0][0])
        assert rel.form == "exact"
        assert "==" in rel.pretty_term

    def test_a_dividing_credit_path_asserts_the_directional_bound(self) -> None:
        """Bitwise equality would fire on correct truncating code, so the
        assertion is the no-value-extraction bound instead."""
        rel = order_relation(find_order_candidates(ORDER_SENSITIVE)[0][0])
        assert rel.form == "directional"
        assert "<=" in rel.pretty_term
        assert "==" not in rel.pretty_term

    def test_both_actors_are_read_back(self) -> None:
        rel = order_relation(find_order_candidates(ORDER_INSENSITIVE)[0][0])
        joined = "\n".join(rel.handler_accessors)
        assert "actorB" in joined and "orderABTotal" in joined


class TestReplayIdempotencePrecondition:
    """Without the consume-once gate the relation fires on every repeatable
    function, and a second `deposit` is not a double-spend. (#3359)"""

    def test_a_consume_once_marker_selects(self) -> None:
        cands, _ = find_replay_candidates(REPLAY_UNGUARDED)
        assert [c.function for c in cands] == ["claim"]
        assert cands[0].marker == "claimed"
        assert cands[0].marker_kind == "flag"
        assert cands[0].ledger == "credited"

    def test_a_guarded_claim_still_selects(self) -> None:
        """The marker declares intent; whether the guard actually holds is what
        the campaign decides, not the precondition."""
        assert [c.function for c in find_replay_candidates(REPLAY_GUARDED)[0]] == [
            "claim",
        ]

    def test_a_legitimately_repeatable_op_does_not_select(self) -> None:
        cands, rejections = find_replay_candidates(REPEATABLE)
        assert cands == []
        assert rejections == []

    def test_a_pause_flag_is_not_read_as_a_consume_marker(self) -> None:
        """`paused` contains `used`. A bare substring match would select a
        pause flag as single-use and fire on a correct pausable contract, so
        the vocabulary anchors to the identifier start or a camel hump."""
        cands, rejections = find_replay_candidates(PAUSE_FLAG)
        assert cands == []
        assert rejections == []

    def test_a_toggle_is_refused(self) -> None:
        cands, rejections = find_replay_candidates(TOGGLED_MARKER)
        assert cands == []
        assert "toggle" in rejections[0].reason
        assert rejections[0].relation == "replay-idempotence"

    def test_an_admin_gated_op_is_refused(self) -> None:
        cands, rejections = find_replay_candidates(ADMIN_MARKER)
        assert cands == []
        assert "admin gated" in rejections[0].reason

    def test_a_marker_with_no_readable_ledger_is_refused_not_guessed(self) -> None:
        """Nothing observable to compare, so "replaying changed nothing" cannot
        be decided here at all — and saying so is not the same as silence."""
        cands, rejections = find_replay_candidates(MARKER_NO_LEDGER)
        assert cands == []
        assert "cannot be decided" in rejections[0].reason
        assert "message-lifecycle" in rejections[0].reason

    def test_a_terminal_lifecycle_state_is_reused_not_re_detected(self) -> None:
        """The composition note on #3359: where the consume-once marker IS a
        lifecycle state, p2 already decided it."""
        assert find_replay_candidates(LIFECYCLE_MARKER)[0] == []
        cands, _ = find_replay_candidates(LIFECYCLE_MARKER, STATE_MACHINE)
        assert [c.function for c in cands] == ["fulfill"]
        assert cands[0].marker == "Completed"
        assert cands[0].marker_source == "state-machine-analysis"

    def test_a_malformed_state_machine_artifact_is_a_no_op(self) -> None:
        for bad in ({}, {"machines": "nope"}, {"machines": [None]}):
            assert find_replay_candidates(LIFECYCLE_MARKER, bad)[0] == []


class TestReplayIdempotenceRelation:
    def test_the_relation_is_an_exact_ground_specir_term(self) -> None:
        """Consumed or not is a boolean state property: no rounding slack."""
        rel = replay_relation(find_replay_candidates(REPLAY_UNGUARDED)[0][0])
        assert rel.form == "exact"
        assert "onceTotal" in rel.pretty_term
        assert "twiceTotal" in rel.pretty_term
        assert rel.expression.startswith("assert(")

    def test_the_precondition_names_the_marker(self) -> None:
        rel = replay_relation(find_replay_candidates(REPLAY_UNGUARDED)[0][0])
        assert "claimed" in rel.precondition
        assert "not a toggle" in rel.precondition


class TestAllFamilies:
    def test_derive_relations_covers_every_family(self) -> None:
        src = REPLAY_UNGUARDED
        relations, _ = derive_relations(src)
        assert {r.relation for r in relations} == {
            "split-equivalence", "order-independence", "replay-idempotence",
        }

    def test_families_can_be_narrowed(self) -> None:
        relations, _ = derive_relations(
            REPLAY_UNGUARDED, families=["replay-idempotence"],
        )
        assert {r.relation for r in relations} == {"replay-idempotence"}

    def test_an_unknown_family_selects_nothing_rather_than_everything(self) -> None:
        relations, _ = derive_relations(REPLAY_UNGUARDED, families=["nonsense"])
        assert relations == []

    def test_the_report_counts_each_family_separately(self) -> None:
        relations, rejections = derive_relations(REPLAY_UNGUARDED)
        report = applicability_report(relations, rejections)
        assert report["families"]["replay-idempotence"]["relationCount"] == 1
        assert report["families"]["order-independence"]["relationCount"] == 1
        assert {r["relation"] for r in report["relations"]} == {
            "split-equivalence", "order-independence", "replay-idempotence"}

    def test_derive_order_and_replay_helpers_agree_with_derive_relations(
        self,
    ) -> None:
        combined, _ = derive_relations(REPLAY_UNGUARDED)
        ids = {r.id for r in combined}
        assert {r.id for r in derive_order_relations(REPLAY_UNGUARDED)[0]} <= ids
        assert {r.id for r in derive_replay_relations(REPLAY_UNGUARDED)[0]} <= ids


class TestAccrualOrderPrecondition:
    def test_an_op_that_credits_shares_made_of_the_amount_selects(self) -> None:
        (cand,), rejections = find_accrual_candidates(STALE_ACCRUAL)
        assert (cand.accrual, cand.function) == ("accrue", "deposit")
        assert cand.getters == ("shares", "assetsOf")
        assert rejections == []

    def test_a_token_that_mints_to_the_caller_selects(self) -> None:
        source = STALE_ACCRUAL.replace("shares[msg.sender] += minted", "_mint(msg.sender, minted)")
        (cand,), _ = find_accrual_candidates(source)
        assert "balanceOf" in cand.getters

    def test_an_admin_gated_accrual_is_refused(self) -> None:
        source = STALE_ACCRUAL.replace("accrue() public", "accrue() public onlyOwner")
        candidates, (rejection,) = find_accrual_candidates(source)
        assert candidates == [] and rejection.relation == "accrual-order"

    @pytest.mark.parametrize("old, new", [
        ("function accrue()", "function accrue(uint256 id)"),
        ("block.timestamp", "epoch"),
        ("shares[msg.sender] +=", "shares[address(this)] +="),
    ])
    def test_what_does_not_select(self, old: str, new: str) -> None:
        assert find_accrual_candidates(STALE_ACCRUAL.replace(old, new))[0] == []

    def test_a_clock_read_in_a_helper_counts(self) -> None:
        source = STALE_ACCRUAL.replace(
            "block.timestamp - last", "_span()",
        ).replace("last = block.timestamp;", "_stamp();").replace(
            "function deposit",
            "function _span() internal view returns (uint256) { return block.timestamp - last; }\n"
            "    function _stamp() internal { last = block.timestamp; }\n    function deposit")
        assert find_accrual_candidates(source)[0]

    def test_each_account_is_compared_on_its_own(self) -> None:
        (rel,), _ = derive_accrual_relations(STALE_ACCRUAL)
        assert rel.form == "exact" and rel.expression
        assert "early_assetsOf_actor()" in rel.pretty_term.replace("handler.", "")
        assert "late_assetsOf_actorB" in rel.pretty_term

    def test_two_accruals_of_one_op_get_a_test_each(self) -> None:
        source = STALE_ACCRUAL.replace(
            "function deposit", "function sync() external { accrue(); }\n    function deposit")
        relations, _ = derive_accrual_relations(source)
        suite = generate_metamorphic_suite(
            target_contract="Savings", import_path="src/Savings.sol", relations=relations,
            candidates=find_accrual_candidates(source)[0], source_text=source)
        assert suite.count("function testMetamorphic_accrual_") == 2
        assert suite.count("function _same(") == 1


class TestShippingDiscipline:
    def test_nothing_is_enabled_by_default(self) -> None:
        """The acceptance bar is a false-positive rate measured by execution
        across the corpus; that measurement does not exist yet."""
        assert ENABLED_BY_DEFAULT == frozenset()

    def test_every_declared_relation_is_implemented(self) -> None:
        """Declared-and-not-built read as a design decision from inside the
        module and as a gap from outside it. #3358/#3359 closed both."""
        assert set(IMPLEMENTED) == set(RELATIONS)
        assert IMPLEMENTED[0] == "split-equivalence"

    def test_report_separates_applicability_from_false_positive_rate(self) -> None:
        relations, rejections = derive_split_relations(EXACT)
        report = applicability_report(relations, rejections)
        notes = " ".join(report["summary"]["notes"])
        assert "precondition applicability is not that number" in notes
        assert report["enabledByDefault"] is False
        assert report["notImplemented"] == []

    def test_a_family_with_no_corpus_number_says_so(self) -> None:
        """Only split-equivalence has been measured. Carrying its 16% next to
        two families that were never measured is how one number gets read as
        three."""
        report = applicability_report([], [])
        families = report["families"]
        assert "102 Web3Bugs targets" in families["split-equivalence"]["corpusEvidence"]
        for name in ("order-independence", "replay-idempotence"):
            assert "NO corpus measurement" in families[name]["corpusEvidence"]
            assert families[name]["enabledByDefault"] is False

    def test_disabled_run_derives_but_asserts_nothing(self, tmp_path: Path) -> None:
        result = run_metamorphic_harness(
            tmp_path, target_contract="ExactVault", import_path="src/E.sol",
            source_text=EXACT, enabled=False,
        )
        assert result["relations"], "relations must still be derived and reported"
        assert result["generated"] is False
        assert not (tmp_path / "test" / "audit-core").exists()
        assert "opt-in" in result["skippedReason"]
        assert result["summary"]["verdict"].startswith("not run")


class TestSuiteGeneration:
    def _suite(self, src: str, contract: str) -> str:
        relations, _ = derive_split_relations(src)
        candidates, _ = find_split_candidates(src)
        return generate_metamorphic_suite(
            target_contract=contract, import_path="src/X.sol",
            relations=relations, candidates=candidates, source_text=src,
        )

    def test_emits_a_test_per_relation(self) -> None:
        assert "testMetamorphic_split_deposit" in self._suite(EXACT, "ExactVault")

    def test_amount_is_divisible_by_the_part_count(self) -> None:
        """The harness must not introduce rounding of its own — any divergence
        that shows up has to be the protocol's."""
        suite = self._suite(EXACT, "ExactVault")
        assert "uint256 amount = part * 4;" in suite

    def test_a_revert_on_either_side_is_not_reported_as_a_divergence(self) -> None:
        suite = self._suite(EXACT, "ExactVault")
        assert "if (!okBulk || !okSplit) return;" in suite

    def _all(self, src: str, contract: str) -> str:
        relations, _ = derive_relations(src)
        return generate_metamorphic_suite(
            target_contract=contract, import_path="src/X.sol",
            relations=relations, candidates=find_candidates(src), source_text=src,
        )

    def test_the_order_test_drives_two_distinct_actors(self) -> None:
        suite = self._all(ORDER_INSENSITIVE, "PlainVault")
        assert "testMetamorphic_order_deposit" in suite
        assert "vm.prank(actor);" in suite and "vm.prank(actorB);" in suite
        assert "address internal actorB" in suite

    def test_the_order_test_uses_two_different_sizes(self) -> None:
        """Equal ops commute trivially, so a same-amount pair would pass on
        exactly the code the relation hunts."""
        suite = self._all(ORDER_INSENSITIVE, "PlainVault")
        assert "uint256 amountB = (seedB % 1e18) + 1 + amountA;" in suite

    def test_a_dividing_credit_path_emits_the_bounded_difference(self) -> None:
        suite = self._all(ORDER_SENSITIVE, "FeeVault")
        assert "assertLe(" in suite
        assert "abTotal - baTotal : baTotal - abTotal" in suite

    def test_an_exact_credit_path_emits_equality(self) -> None:
        suite = self._all(ORDER_INSENSITIVE, "PlainVault")
        assert "assertEq(\n            abTotal, baTotal," in suite

    def test_the_replay_test_ignores_the_replay_call_outcome(self) -> None:
        """A correct guard may revert or may no-op, and both are fine — the
        ledger is the oracle, not the second call's return."""
        suite = self._all(REPLAY_UNGUARDED, "Airdrop")
        assert "testMetamorphic_replay_claim" in suite
        assert "okReplay;" in suite
        assert "if (!okOnce || !okFirst) return;" in suite

    def test_one_function_can_carry_relations_from_several_families(self) -> None:
        """The suite indexes candidates by (family, function): a name-only index
        handed the order test a split candidate."""
        suite = self._all(REPLAY_UNGUARDED, "Airdrop")
        for prefix in ("split", "order", "replay"):
            assert f"testMetamorphic_{prefix}_claim" in suite

    def test_a_zero_argument_replay_op_encodes_without_a_dangling_comma(
        self,
    ) -> None:
        """`claim()` takes no arguments, and the emitter's `"{sig}", {args}`
        form then shipped `abi.encodeWithSignature("claim()", )` — solc's
        `Error (6933): Expected primary expression`, which fails the build for
        the whole project, not just the generated suite. Same emitter bug as
        the differential harness's injected call. (#3689)"""
        suite = self._all(REPLAY_NO_ARGS, "NoArgAirdrop")
        assert "testMetamorphic_replay_claim" in suite
        assert 'abi.encodeWithSignature("claim()")' in suite
        assert '", )' not in suite

    def test_the_generated_solidity_is_evenly_indented(self) -> None:
        """A multi-line block interpolated into a dedented f-string kills the
        dedent for the whole template, and the suite comes out ragged."""
        suite = self._all(REPLAY_UNGUARDED, "Airdrop")
        for line in suite.splitlines():
            if line.strip():
                assert (len(line) - len(line.lstrip())) % 4 == 0, line


class TestParsing:
    def test_parses_the_tagged_violation(self) -> None:
        out = "[FAIL: AUDITCORE-METAMORPHIC split-equivalence in deposit]"
        parsed = parse_violations(out)
        assert len(parsed) == 1
        assert parsed[0]["relation"] == "split-equivalence"
        assert parsed[0]["function"] == "deposit"

    def test_deduped(self) -> None:
        line = "AUDITCORE-METAMORPHIC split-equivalence in deposit"
        assert len(parse_violations(f"{line}\n{line}")) == 1

    def test_clean_output_yields_nothing(self) -> None:
        assert parse_violations("Suite result: ok. 1 passed") == []

    @pytest.mark.parametrize(
        ("relation", "phrase"),
        [
            ("split-equivalence", "of size N"),
            ("order-independence", "depending on the order"),
            ("accrual-order", "before the accrual computed from it"),
            ("replay-idempotence", "not single use"),
        ],
    )
    def test_each_family_explains_its_own_failure(
        self, relation: str, phrase: str,
    ) -> None:
        """"The relation did not hold" tells a reader nothing they can act on,
        and the families fail for entirely different reasons."""
        parsed = parse_violations(
            f"AUDITCORE-METAMORPHIC {relation} in claim",
        )
        assert phrase in parsed[0]["note"]


class TestHonestDegradation:
    def test_absent_suite_is_not_run_not_a_pass(self, tmp_path: Path) -> None:
        result = run_metamorphic(tmp_path)
        assert result["ran"] is False and result["ok"] is False
        assert result["skippedReason"]

    def test_no_candidate_is_reported_as_such(self, tmp_path: Path) -> None:
        result = run_metamorphic_harness(
            tmp_path, target_contract="Emitter", import_path="src/E.sol",
            source_text=NO_LEDGER, enabled=True,
        )
        assert result["relations"] == []
        assert "precondition" in result["skippedReason"]


# Interest is due on what was there while the time passed. `deposit` prices the new
# shares, and adds its own amount to the total, before that interest is added.
STALE_ACCRUAL = """\
pragma solidity ^0.8.13;
contract Savings {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets;
    uint256 internal last = block.timestamp;

    function accrue() public {
        totalAssets += totalAssets * (block.timestamp - last) / 3650 days;
        last = block.timestamp;
    }

    function deposit(uint256 amount) external {
        uint256 minted = totalShares == 0 ? amount : amount * totalShares / totalAssets;
        totalAssets += amount;
        totalShares += minted;
        shares[msg.sender] += minted;
    }

    function assetsOf(address who) external view returns (uint256) {
        return totalShares == 0 ? 0 : shares[who] * totalAssets / totalShares;
    }
}
"""
FRESH_ACCRUAL = STALE_ACCRUAL.replace(
    "external {\n        uint256 minted", "external {\n        accrue();\n        uint256 minted")


# ── end-to-end, needs Foundry ───────────────────────────────────────────


def _foundry_project(tmp_path: Path, name: str, source: str) -> Path:
    repo = tmp_path / "proj"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / f"src/{name}.sol").write_text(source)
    (repo / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nout = "out"\nlibs = ["lib"]\ntest = "test"\n'
    )
    std = Path.home() / ".foundry" / "forge-std-cache"
    lib = repo / "lib" / "forge-std"
    lib.parent.mkdir(parents=True, exist_ok=True)
    if std.is_dir():
        shutil.copytree(std, lib)
    else:
        subprocess.run(
            ["forge", "install", "foundry-rs/forge-std", "--no-git"],
            cwd=repo, capture_output=True, timeout=300, check=False,
        )
    return repo


needs_forge = pytest.mark.skipif(
    shutil.which("forge") is None, reason="forge not installed",
)


@needs_forge
def test_fires_on_per_call_truncating_fee(tmp_path: Path) -> None:
    """Splitting one deposit into four pays less fee, because the fee truncates
    per call — the rounding-favours-one-path class."""
    repo = _foundry_project(tmp_path, "Rounding", ROUNDING)
    result = run_metamorphic_harness(
        repo, target_contract="RoundingVault", import_path="src/Rounding.sol",
        source_text=ROUNDING, enabled=True,
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert [v["function"] for v in result["violations"]] == ["deposit"]


@needs_forge
def test_stays_silent_on_exactly_equivalent_code(tmp_path: Path) -> None:
    """The half that matters most: no fire on correct code."""
    repo = _foundry_project(tmp_path, "Exact", EXACT)
    result = run_metamorphic_harness(
        repo, target_contract="ExactVault", import_path="src/Exact.sol",
        source_text=EXACT, enabled=True,
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert result["violations"] == []
    assert result["summary"]["verdict"] == "relation holds"


@needs_forge
def test_writes_the_artifact(tmp_path: Path) -> None:
    repo = _foundry_project(tmp_path, "Exact", EXACT)
    out = tmp_path / "out"
    run_metamorphic_harness(
        repo, target_contract="ExactVault", import_path="src/Exact.sol",
        source_text=EXACT, enabled=True, execute=False, output_dir=out,
    )
    data = json.loads((out / "metamorphic.json").read_text())
    assert data["suite"] == "test/audit-core/Metamorphic.t.sol"
    assert data["relations"][0]["id"] == "met-split-deposit"


def _violated(result: dict) -> set[str]:
    return {v["relation"] for v in result["violations"]}


@needs_forge
def test_order_independence_fires_on_an_order_sensitive_rebate(
    tmp_path: Path,
) -> None:
    """The rebate is measured against a total the OTHER deposit moves, so the
    aggregate credited depends on which deposit ran first. (#3358)"""
    repo = _foundry_project(tmp_path, "FeeVault", ORDER_SENSITIVE)
    result = run_metamorphic_harness(
        repo, target_contract="FeeVault", import_path="src/FeeVault.sol",
        source_text=ORDER_SENSITIVE, enabled=True,
        families=["order-independence"],
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert _violated(result) == {"order-independence"}


@needs_forge
def test_order_independence_stays_silent_when_the_ops_commute(
    tmp_path: Path,
) -> None:
    """The half that matters most: no fire on correct code."""
    repo = _foundry_project(tmp_path, "PlainVault", ORDER_INSENSITIVE)
    result = run_metamorphic_harness(
        repo, target_contract="PlainVault", import_path="src/PlainVault.sol",
        source_text=ORDER_INSENSITIVE, enabled=True,
        families=["order-independence"],
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert result["violations"] == []
    assert result["summary"]["verdict"] == "relation holds"


@needs_forge
def test_replay_idempotence_fires_on_a_claim_with_no_dedup_guard(
    tmp_path: Path,
) -> None:
    """The marker is written and never checked, which is the double-claim shape
    #3359 names. (#3359)"""
    repo = _foundry_project(tmp_path, "Airdrop", REPLAY_UNGUARDED)
    result = run_metamorphic_harness(
        repo, target_contract="Airdrop", import_path="src/Airdrop.sol",
        source_text=REPLAY_UNGUARDED, enabled=True,
        families=["replay-idempotence"],
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert _violated(result) == {"replay-idempotence"}


@needs_forge
def test_replay_idempotence_stays_silent_on_a_guarded_claim(
    tmp_path: Path,
) -> None:
    repo = _foundry_project(tmp_path, "SafeAirdrop", REPLAY_GUARDED)
    result = run_metamorphic_harness(
        repo, target_contract="SafeAirdrop", import_path="src/SafeAirdrop.sol",
        source_text=REPLAY_GUARDED, enabled=True,
        families=["replay-idempotence"],
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert result["violations"] == []
    assert result["summary"]["verdict"] == "relation holds"


@needs_forge
@pytest.mark.parametrize("source, violated", [
    (STALE_ACCRUAL, {"accrual-order"}), (FRESH_ACCRUAL, set())])
def test_accrual_order_tells_a_stale_deposit_from_a_fresh_one(
    tmp_path: Path, source: str, violated: set[str],
) -> None:
    repo = _foundry_project(tmp_path, "Savings", source)
    result = run_metamorphic_harness(
        repo, target_contract="Savings", import_path="src/Savings.sol",
        source_text=source, enabled=True, families=["accrual-order"],
    )
    assert result["campaign"]["ran"] is True, result["campaign"]["skippedReason"]
    assert _violated(result) == violated
