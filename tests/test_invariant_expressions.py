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
        # The reason names the insert path since #3472: an unknown id is now a
        # recordable NEW invariant when the payload carries a statement, so the
        # skip has to say what was missing rather than only that it did not join.
        assert out["skipped"][0]["reason"].startswith("unknown invariant id")
        assert "needs both a statement" in out["skipped"][0]["reason"]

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


# ── #3405: the shape the producer actually emits ────────────────────────────


def _real_spec_reconstruction_output() -> dict:
    """A real `spec_reconstruction` artefact, not a hand-built fixture.

    A test that feeds `_rows` a `{"invariants": [...]}` fixture passed for the
    entire life of this bug and proved nothing: that is a shape the producer
    never emits. So this drives the producer and round-trips its own output.
    """
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        _extract_invariants,
    )

    fingerprint = {"category": "vault", "ercsDetected": ["ERC-4626"],
                   "upgradeModel": "UUPS"}
    value_flow = {"valueCustody": {"direct": ["contracts/Vault.sol"]},
                  "feeExtractionPoints": ["collectFee"]}
    actors = {"actors": [{"name": "Admin", "powers": ["setFee", "pause"]}]}
    return _extract_invariants(fingerprint, value_flow, actors, {}).to_dict()


class TestTheProducerShapeIsReadable:
    def test_prepare_sees_the_category_keyed_artefact(self):
        # `_rows` accepted a flat list or {"invariants": [...]} and nothing
        # else, so a valid populated artefact yielded 0 tasks and the note named
        # spec_reconstruction — the producer that had already run successfully.
        artefact = _real_spec_reconstruction_output()
        assert "invariants" not in artefact          # the shape really is keyed
        assert artefact["accounting"]

        out = prepare_invariant_expression_tasks(artefact)
        assert out["taskCount"] > 0
        assert "spec_reconstruction" not in out["notes"]

    def test_apply_lands_on_a_category_keyed_record(self):
        artefact = _real_spec_reconstruction_output()
        target = artefact["authorization"][0]["id"]
        out = apply_invariant_expressions(
            artefact, [{"invariantId": target, "expression": "target.f() == 1"}])
        assert out["appliedCount"] == 1
        applied = next(i for i in artefact["authorization"] if i["id"] == target)
        assert applied["expression"] == "target.f() == 1"

    def test_the_category_structure_survives_a_round_trip(self, tmp_path):
        # Had the unregistered gate key been fixed alone, `apply` would have
        # written back `_rows`' flat model and destroyed the categories
        # `threat_outputs` reads. Fixing that bug without this one is worse than
        # the failure it fixes.
        artefact = _real_spec_reconstruction_output()
        before = {k: len(v) for k, v in artefact.items() if isinstance(v, list)}
        tasks = prepare_invariant_expression_tasks(artefact, output_dir=tmp_path)
        proposals = [{"invariantId": t["invariantId"], "expression": "target.f()"}
                     for t in tasks["tasks"]]

        (tmp_path / "invariants.json").write_text(json.dumps(artefact))
        apply_invariant_expressions(artefact, proposals, output_dir=tmp_path)

        written = json.loads((tmp_path / "invariants.json").read_text())
        assert {k: len(v) for k, v in written.items() if isinstance(v, list)} == before
        assert "invariants" not in written
        assert all(
            i["expression"] for i in written["authorization"]
        ), "the expressions actually landed"

    def test_an_empty_upstream_never_overwrites_invariants_json(self, tmp_path):
        # `invariants or {}` on an absent upstream used to reach the write-back
        # and replace a real artefact with `{}`.
        real = _real_spec_reconstruction_output()
        (tmp_path / "invariants.json").write_text(json.dumps(real))
        apply_invariant_expressions(
            {}, [{"invariantId": "acc-1", "expression": "x"}], output_dir=tmp_path)
        assert json.loads((tmp_path / "invariants.json").read_text()) == real

    def test_the_flat_and_wrapped_shapes_still_read(self):
        # The other two shapes in the tree keep working.
        from audit_core.phases.p2_threat_modeling.invariant_shapes import (
            invariant_records,
        )

        assert invariant_records([PROSE]) == [PROSE]
        assert invariant_records({"invariants": [PROSE]}) == [PROSE]
        assert invariant_records({"accounting": [PROSE]}) == [PROSE]
        assert invariant_records(None) == []
        assert invariant_records({"notes": "a string, not a record list"}) == []

    def test_the_shared_reader_is_the_only_reader(self):
        # threat_outputs counted 25 invariants for the same artefact that
        # invariant_expressions read as 0, because each had its own flattener.
        from audit_core.phases.p2_threat_modeling.invariant_shapes import (
            invariant_records,
        )
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            substance_tally,
        )

        artefact = _real_spec_reconstruction_output()
        tally = substance_tally({}, artefact)
        assert tally["invariants"] == len(invariant_records(artefact))
        assert tally["invariants"] == len(
            prepare_invariant_expression_tasks(artefact)["tasks"]
        ) + prepare_invariant_expression_tasks(artefact)["alreadyEncoded"]


def test_the_apply_gate_key_is_registered() -> None:
    # `_gate_phase("invariant_expressions_apply", ...)` has been in both
    # entrypoints since they were written, and the key was never in PHASE_INPUTS
    # — so `get_spec` raised KeyError before any gate-enable check ran, and the
    # tool could not complete on either surface. (#3405)
    from audit_core.phase_inputs import GATE_REFUSE, get_spec

    spec = get_spec("invariant_expressions_apply")
    assert spec.gate == GATE_REFUSE
    assert [a.filename for a in spec.artifacts] == ["invariants.json"]
    assert spec.cli_handler == "_cmd_invariant_expressions_apply"
    assert spec.mcp_tool == "apply_invariant_expressions"


def test_every_gated_key_is_registered() -> None:
    # The general form of the bug: an entrypoint gating on a key nobody declared
    # fails with an unrelated KeyError, and the override flag cannot rescue it.
    import re
    from pathlib import Path

    import audit_core.cli as cli_mod
    import audit_core.mcp_server as mcp_mod
    from audit_core.phase_inputs import PHASE_INPUTS

    gated: set[str] = set()
    for module in (cli_mod, mcp_mod):
        source = Path(module.__file__).read_text()
        gated |= set(re.findall(
            r"""_gate_phase\(\s*["']([A-Za-z_]+)["']""", source))
    assert gated, "the gate-key scan found nothing; the call shape changed"
    assert gated <= set(PHASE_INPUTS), sorted(gated - set(PHASE_INPUTS))


# ── #3472 — the reasoning layer must be able to record what it derived ────


class TestANewInvariantCanBeRecorded:
    """apply was join-only against spec_reconstruction, so the recordable
    invariant set was capped at whatever the automated extractor found. On the
    reported engagement the reasoning layer derived 29 encodable invariants --
    three mapping onto confirmed high-severity bugs -- and not one could be
    written down, while 12 of the extractor's 31 were dispatch-tag noise."""

    def _artifact(self):
        return {"accounting": [
            {"id": "acc-supply", "description": "supply is conserved",
             "category": "accounting", "expression": ""},
        ]}

    def test_a_derived_invariant_is_inserted(self):
        inv = self._artifact()
        res = apply_invariant_expressions(inv, [{
            "invariantId": "INV-07",
            "statement": "the encoder and decoder round-trip",
            "expression": "keccak256(abi.encode(a)) == keccak256(raw)",
            "category": "accounting",
        }])
        assert res["appliedCount"] == 1
        assert res["inserted"][0]["invariantId"] == "INV-07"
        rec = [r for r in inv["accounting"] if r["id"] == "INV-07"][0]
        assert rec["expression"].startswith("keccak256")
        assert rec["source"] == "auditor-derived"

    def test_it_lands_in_the_category_it_names(self):
        inv = self._artifact()
        apply_invariant_expressions(inv, [{
            "invariantId": "INV-08", "statement": "only owner may sweep",
            "expression": "vm.expectRevert(); target.sweep();",
            "category": "authorization",
        }])
        assert [r["id"] for r in inv["authorization"]] == ["INV-08"]
        # The category-keyed structure threat_outputs reads must survive.
        assert [r["id"] for r in inv["accounting"]] == ["acc-supply"]

    def test_an_unknown_category_falls_back_rather_than_vanishing(self):
        inv = self._artifact()
        apply_invariant_expressions(inv, [{
            "invariantId": "INV-09", "statement": "s", "expression": "e",
            "category": "not-a-category",
        }])
        assert "INV-09" in [r["id"] for r in inv["accounting"]]

    def test_a_payload_too_thin_to_be_a_record_is_still_skipped(self):
        inv = self._artifact()
        res = apply_invariant_expressions(
            inv, [{"invariantId": "INV-10", "expression": "e"}])
        assert res["appliedCount"] == 0
        assert "needs both a statement" in res["skipped"][0]["reason"]

    def test_the_existing_fill_path_is_unchanged(self):
        inv = self._artifact()
        res = apply_invariant_expressions(
            inv, [{"invariantId": "acc-supply", "expression": "a == b"}])
        assert res["appliedCount"] == 1
        assert res["inserted"] == []
        assert inv["accounting"][0]["expression"] == "a == b"


class TestAWrongExpressionCanBeCorrected:
    """The no-clobber default is right, but it also meant an expression the
    auditor knows is wrong could only be fixed by hand-editing the artifact."""

    def _written(self):
        return {"accounting": [
            {"id": "acc-supply", "description": "d", "category": "accounting",
             "expression": "Concrete(target).f()"},
        ]}

    def test_no_clobber_is_still_the_default(self):
        inv = self._written()
        res = apply_invariant_expressions(
            inv, [{"invariantId": "acc-supply", "expression": "better()"}])
        assert res["appliedCount"] == 0
        assert "replace=true" in res["skipped"][0]["reason"]
        assert inv["accounting"][0]["expression"] == "Concrete(target).f()"

    def test_replace_corrects_it_and_keeps_the_prior(self):
        inv = self._written()
        res = apply_invariant_expressions(
            inv, [{"invariantId": "acc-supply", "expression": "better()"}],
            replace=True)
        assert inv["accounting"][0]["expression"] == "better()"
        assert res["applied"][0]["previousExpression"] == "Concrete(target).f()"

    def test_per_proposal_replace_also_works(self):
        inv = self._written()
        apply_invariant_expressions(inv, [{
            "invariantId": "acc-supply", "expression": "better()",
            "replace": True}])
        assert inv["accounting"][0]["expression"] == "better()"

    def test_an_empty_expression_never_erases_even_with_replace(self):
        inv = self._written()
        res = apply_invariant_expressions(
            inv, [{"invariantId": "acc-supply", "expression": ""}], replace=True)
        assert res["appliedCount"] == 0
        assert inv["accounting"][0]["expression"] == "Concrete(target).f()"
