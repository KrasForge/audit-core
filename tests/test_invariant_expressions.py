"""Tests for Phase 2E — authoring the ``expression`` Phase 5 compiles.

The gap this closes: ``expression`` is documented in a dataclass comment and
nowhere else — no skill, command or phase doc ever asked for it. Measured across
ten engagements that left 983 invariants carrying 2 expressions, so
``invariant_suite`` encoded 0 of 2705 properties and every fuzz campaign that ran
decided nothing.
"""

from __future__ import annotations

import json

from audit_core.phases.p2_threat_modeling.invariant_expressions import (
    apply_invariant_expressions,
    prepare_invariant_expression_tasks,
)

PROSE = {"id": "INV-001", "description": "Only the owner may set the fee",
         "category": "access-control", "locus": "Pool", "expression": ""}
ENCODED = {"id": "INV-002", "description": "supply is backed",
           "expression": "target.totalSupply() <= target.balanceOf(address(0))"}


def _art(rows):
    return {"invariants": rows}


class TestPrepareAsksOnlyForWhatIsMissing:
    def test_a_prose_invariant_becomes_a_task(self):
        out = prepare_invariant_expression_tasks(_art([PROSE]))
        assert out["taskCount"] == 1
        task = out["tasks"][0]
        assert task["invariantId"] == "INV-001"
        assert task["targetFields"] == ["expression"]
        assert "Only the owner" in task["description"]

    def test_an_encoded_invariant_is_counted_not_re_asked(self):
        out = prepare_invariant_expression_tasks(_art([PROSE, ENCODED]))
        assert out["taskCount"] == 1
        assert out["alreadyEncoded"] == 1
        assert [t["invariantId"] for t in out["tasks"]] == ["INV-001"]

    def test_public_members_travel_with_the_task(self):
        """The agent must write against names that exist, or p5 drops it."""
        out = prepare_invariant_expression_tasks(
            _art([PROSE]), public_members=["totalSupply", "barFee"])
        assert out["tasks"][0]["context"]["publicMembers"] == [
            "totalSupply", "barFee"]

    def test_the_instructions_name_both_shapes(self):
        """A scenario is how 'only R may call F' gets stated at all."""
        out = prepare_invariant_expression_tasks(_art([PROSE]))
        instructions = out["tasks"][0]["instructions"]
        assert "PREDICATE" in instructions
        assert "SCENARIO" in instructions
        assert "vm.prank" in instructions

    def test_empty_input_says_which_step_is_missing(self):
        out = prepare_invariant_expression_tasks({})
        assert out["taskCount"] == 0
        assert "spec_reconstruction" in out["notes"]

    def test_tasks_are_written_when_an_output_dir_is_given(self, tmp_path):
        prepare_invariant_expression_tasks(_art([PROSE]), output_dir=tmp_path)
        written = json.loads(
            (tmp_path / "invariant-expression-tasks.json").read_text())
        assert written["taskCount"] == 1


class TestApplyNeverDestroysAnAuthoredExpression:
    def test_a_proposal_lands_on_the_invariant(self):
        rows = [dict(PROSE)]
        out = apply_invariant_expressions(
            _art(rows), [{"invariantId": "INV-001", "expression": "target.f() == 1"}])
        assert out["appliedCount"] == 1
        assert rows[0]["expression"] == "target.f() == 1"
        assert rows[0]["expressionLang"] == "solidity"

    def test_an_existing_expression_is_never_overwritten(self):
        rows = [dict(ENCODED)]
        out = apply_invariant_expressions(
            _art(rows), [{"invariantId": "INV-002", "expression": "target.g()"}])
        assert out["appliedCount"] == 0
        assert rows[0]["expression"] == ENCODED["expression"]
        assert "already set by auditor" in out["skipped"][0]["reason"]

    def test_an_empty_proposal_cannot_erase_anything(self):
        """Having nothing to say must not blank a real expression."""
        rows = [dict(PROSE)]
        out = apply_invariant_expressions(
            _art(rows),
            [{"invariantId": "INV-001", "expression": "",
              "notes": "not stateable without an event oracle"}])
        assert out["appliedCount"] == 0
        assert rows[0]["expression"] == ""
        assert "event oracle" in out["skipped"][0]["reason"]

    def test_the_terse_id_to_string_form_is_accepted(self):
        rows = [dict(PROSE)]
        out = apply_invariant_expressions(_art(rows), {"INV-001": "target.f()"})
        assert out["appliedCount"] == 1
        assert rows[0]["expression"] == "target.f()"

    def test_the_wrapped_proposals_form_is_accepted(self):
        rows = [dict(PROSE)]
        out = apply_invariant_expressions(
            _art(rows),
            {"proposals": [{"invariantId": "INV-001", "expression": "target.f()"}]})
        assert out["appliedCount"] == 1

    def test_missing_records_name_the_step_to_run(self):
        """Not the generic 'unknown id' that hid the real cause for severity."""
        out = apply_invariant_expressions(
            _art([]), [{"invariantId": "INV-001", "expression": "target.f()"}])
        assert "spec_reconstruction" in out["skipped"][0]["reason"]

    def test_an_unknown_id_is_reported_as_such(self):
        out = apply_invariant_expressions(
            _art([dict(PROSE)]),
            [{"invariantId": "INV-999", "expression": "target.f()"}])
        assert out["skipped"][0]["reason"] == "unknown invariant id"

    def test_apply_writes_the_updated_invariants_back(self, tmp_path):
        """The point is that invariants.json now carries expressions."""
        rows = [dict(PROSE)]
        apply_invariant_expressions(
            _art(rows), [{"invariantId": "INV-001", "expression": "target.f()"}],
            output_dir=tmp_path)
        written = json.loads((tmp_path / "invariants.json").read_text())
        assert written["invariants"][0]["expression"] == "target.f()"

    def test_the_note_does_not_promise_the_property_will_be_asserted(self):
        """p5 still compiles each one and drops what does not build."""
        out = apply_invariant_expressions(
            _art([dict(PROSE)]),
            [{"invariantId": "INV-001", "expression": "target.f()"}])
        assert "not what will be asserted" in out["notes"]
