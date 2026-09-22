"""Tests for Phase 2E — authoring the ``expression`` Phase 5 compiles.

The gap this closes: ``expression`` is documented in a dataclass comment and
nowhere else — no skill, command or phase doc ever asked for it. Measured across
ten engagements that left 983 invariants carrying 2 expressions, so
``invariant_suite`` encoded 0 of 2705 properties and every fuzz campaign that ran
decided nothing.
"""

from __future__ import annotations

import json

import pytest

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
        assert "needs a statement" in out["skipped"][0]["reason"]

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
        assert "needs a statement" in res["skipped"][0]["reason"]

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


# ── the all-insert call reaches invariants.json (#3506) ────────────────────

#: The state `spec_reconstruction` leaves on a target it cannot extract from.
_EMPTY_INVARIANTS = {
    "accounting": [], "authorization": [], "lifecycle": [], "economic": [],
    "coverageLimitation": "",
}


def _proposal(inv_id: str, expr: str) -> dict:
    return {inv_id: {
        "statement": f"property {inv_id}",
        "expression": expr,
        "category": "accounting",
    }}


class TestAnAllInsertCallIsPersisted:
    """The write-back guard keyed on `rows`, the PRE-INSERT row count. But the
    #3472 insert path exists to record invariants `spec_reconstruction` never
    emitted, and the case where EVERY proposal is an insert is exactly the case
    where it produced nothing -- so the guard suppressed the write precisely
    when there was the most to write. 67 expressions were appended to the
    in-memory dict, reported `applied: 67`, and discarded on return. (#3506)"""

    def _run(self, tmp_path, invariants, proposals):
        return apply_invariant_expressions(
            invariants, proposals, output_dir=tmp_path)

    def test_the_record_lands_on_disk_not_only_in_the_receipt(self, tmp_path):
        inv = json.loads(json.dumps(_EMPTY_INVARIANTS))
        result = self._run(tmp_path, inv, _proposal("INV-001", "a == b"))
        assert result["appliedCount"] == 1

        on_disk = json.loads((tmp_path / "invariants.json").read_text())
        assert len(on_disk["accounting"]) == 1
        record = on_disk["accounting"][0]
        assert record["id"] == "INV-001"
        assert record["expression"] == "a == b"
        assert record["source"] == "auditor-derived"

    def test_a_call_that_applied_nothing_still_writes_nothing(self, tmp_path):
        # The guard's own intent is preserved exactly: an `invariants` that came
        # back empty from an unreadable upstream must not overwrite a real
        # invariants.json with `{}`.
        (tmp_path / "invariants.json").write_text('{"accounting": [{"id": "X"}]}')
        self._run(tmp_path, {}, {"INV-001": {"notes": "no expression"}})
        kept = json.loads((tmp_path / "invariants.json").read_text())
        assert kept["accounting"] == [{"id": "X"}]

    def test_a_mixed_call_persists_both_halves(self, tmp_path):
        inv = {"accounting": [
            {"id": "INV-000", "description": "existing", "category": "accounting"},
        ]}
        self._run(tmp_path, inv, {
            "INV-000": {"expression": "x > 0"},
            "INV-001": {"statement": "new one", "expression": "y > 0",
                        "category": "accounting"},
        })
        on_disk = json.loads((tmp_path / "invariants.json").read_text())
        by_id = {r["id"]: r for r in on_disk["accounting"]}
        assert by_id["INV-000"]["expression"] == "x > 0"
        assert by_id["INV-001"]["expression"] == "y > 0"


class TestTheReceiptAccumulatesAcrossCalls:
    """Authoring 70 invariants in one call is not realistic, so splitting the
    work is the normal workflow -- and each call truncated the previous one's
    record. Combined with the write-back bug that was unrecoverable. (#3506)"""

    def test_two_calls_both_survive(self, tmp_path):
        inv = json.loads(json.dumps(_EMPTY_INVARIANTS))
        apply_invariant_expressions(
            inv, _proposal("INV-001", "a == b"), output_dir=tmp_path)
        current = json.loads((tmp_path / "invariants.json").read_text())
        apply_invariant_expressions(
            current, _proposal("INV-002", "c == d"), output_dir=tmp_path)

        receipt = json.loads(
            (tmp_path / "invariant-expression-apply.json").read_text())
        ids = sorted(e["invariantId"] for e in receipt["applied"])
        assert ids == ["INV-001", "INV-002"]
        assert receipt["appliedCount"] == 2

        on_disk = json.loads((tmp_path / "invariants.json").read_text())
        assert sorted(r["id"] for r in on_disk["accounting"]) == \
            ["INV-001", "INV-002"]

    def test_re_applying_one_id_supersedes_rather_than_duplicates(self, tmp_path):
        inv = json.loads(json.dumps(_EMPTY_INVARIANTS))
        apply_invariant_expressions(
            inv, _proposal("INV-001", "a == b"), output_dir=tmp_path)
        current = json.loads((tmp_path / "invariants.json").read_text())
        apply_invariant_expressions(
            current, {"INV-001": {"expression": "a >= b", "replace": True}},
            output_dir=tmp_path)
        receipt = json.loads(
            (tmp_path / "invariant-expression-apply.json").read_text())
        applied = [e for e in receipt["applied"] if e["invariantId"] == "INV-001"]
        assert len(applied) == 1
        assert applied[0]["expression"] == "a >= b"

    def test_a_later_success_clears_the_earlier_skip(self, tmp_path):
        inv = json.loads(json.dumps(_EMPTY_INVARIANTS))
        apply_invariant_expressions(
            inv, {"INV-001": {"notes": "still thinking"}}, output_dir=tmp_path)
        receipt = json.loads(
            (tmp_path / "invariant-expression-apply.json").read_text())
        assert [e["invariantId"] for e in receipt["skipped"]] == ["INV-001"]

        apply_invariant_expressions(
            json.loads((tmp_path / "invariants.json").read_text())
            if (tmp_path / "invariants.json").exists() else inv,
            _proposal("INV-001", "a == b"), output_dir=tmp_path)
        receipt = json.loads(
            (tmp_path / "invariant-expression-apply.json").read_text())
        assert receipt["skipped"] == []
        assert [e["invariantId"] for e in receipt["applied"]] == ["INV-001"]

    def test_an_unreadable_prior_receipt_does_not_break_the_call(self, tmp_path):
        (tmp_path / "invariant-expression-apply.json").write_text("{not json")
        inv = json.loads(json.dumps(_EMPTY_INVARIANTS))
        result = apply_invariant_expressions(
            inv, _proposal("INV-001", "a == b"), output_dir=tmp_path)
        assert result["appliedCount"] == 1


class TestPrepareTellsTheTwoEmptiesApart:
    """"spec_reconstruction has not run" and "it ran and produced nothing" need
    different next actions, and this asserted the first when the second was
    true -- sending the auditor back to a step that had already run. (#3507)"""

    def test_a_recorded_limitation_means_it_ran(self):
        out = prepare_invariant_expression_tasks({
            "accounting": [], "authorization": [], "lifecycle": [],
            "economic": [],
            "coverageLimitation": "no invariant was extracted in any category",
        })
        assert out["taskCount"] == 0
        assert "RAN and extracted no invariant" in out["notes"]
        assert "apply_invariant_expressions" in out["notes"]
        assert "Run spec_reconstruction (p2) first" not in out["notes"]

    def test_no_limitation_still_points_at_the_producer(self):
        out = prepare_invariant_expression_tasks({"accounting": []})
        assert "has most likely not run yet" in out["notes"]


# ── #3643: apply validated nothing, so a placeholder counted as encoded ────


class TestMalformedExpressionsAreRejectedNotStored:
    """Non-empty was the entire predicate.

    So `uint256 b = t.x(); <mutate the pool>; assertGe(…)` was accepted,
    counted towards `alreadyEncoded`, and thereby removed from the worklist
    `prepare_invariant_expression_tasks` builds — which re-asks only about
    invariants whose expression is EMPTY. An unanswered invariant stays on the
    list; a placeholder was retired as done, so the handshake could not
    self-heal. It also reported as covered in the CLI's "N/M carry a
    machine-checkable expression" and in certora_spec's prover count.
    """

    PLACEHOLDER = ("uint256 b = t.x(); <mutate the pool>; "
                   "assertGe(t.x(), b, 'fell');")
    LEGIT_LOOP = ("uint128 n = t.n(); for (uint128 i = 0; i < n; ++i) "
                  "assertLe(t.g(i), t.T(), 'over');")

    def _rows(self):
        return [
            {"id": "inv-a", "description": "s", "category": "accounting",
             "expression": ""},
            {"id": "inv-b", "description": "s", "category": "accounting",
             "expression": ""},
        ]

    def test_a_placeholder_is_skipped_with_a_reason(self):
        rows = self._rows()
        out = apply_invariant_expressions(_art(rows), {"proposals": [
            {"invariantId": "inv-a", "expression": self.PLACEHOLDER},
            {"invariantId": "inv-b", "expression": self.LEGIT_LOOP},
        ]})
        reasons = {s["invariantId"]: s["reason"] for s in out["skipped"]}
        assert "inv-a" in reasons
        assert "placeholder" in reasons["inv-a"]
        assert [a["invariantId"] for a in out["applied"]] == ["inv-b"]

    def test_the_placeholder_is_not_written_onto_the_record(self):
        rows = self._rows()
        apply_invariant_expressions(_art(rows), {"proposals": [
            {"invariantId": "inv-a", "expression": self.PLACEHOLDER},
        ]})
        assert rows[0]["expression"] == ""

    def test_the_rejected_invariant_stays_on_the_prepare_worklist(self):
        rows = self._rows()
        apply_invariant_expressions(_art(rows), {"proposals": [
            {"invariantId": "inv-a", "expression": self.PLACEHOLDER},
            {"invariantId": "inv-b", "expression": self.LEGIT_LOOP},
        ]})
        tasks = prepare_invariant_expression_tasks(_art(rows))
        assert [t["invariantId"] for t in tasks["tasks"]] == ["inv-a"]

    def test_an_ordinary_comparison_is_not_read_as_a_placeholder(self):
        """`i < n` and `a > b` are Solidity, not authoring notes — a naive
        angle-bracket grep is exactly the wrong check."""
        from audit_core.phases.p2_threat_modeling.invariant_expressions import (
            expression_defect,
        )

        assert expression_defect(self.LEGIT_LOOP) == ""
        assert expression_defect("target.a() > target.b()") == ""
        assert expression_defect("target.totalSupply() == 1") == ""

    #: The shape the false positive ate: a bounded loop over a mapping table
    #: (`<=` in the bound) plus a threshold comparison (`>` in the assert).
    LOOP_AND_THRESHOLD = (
        "for (uint256 i = 1; i <= Mapper(mapper).mapCounter(); i++) "
        "{ bytes32 key = bytes32(i); "
        "assertTrue(target.dailyLimits(key, relayer) > 0); }"
    )

    @pytest.mark.parametrize("expr", [
        LOOP_AND_THRESHOLD,
        "for (uint256 i = 0; i < n; ++i) assertTrue(t.f(i) > 0);",
        "assertTrue(a < b || c > d);",
        "assertTrue(a < b && c > d);",
        "assertLt(t.min(), t.max()); assertGt(t.cap(), 0);",
    ])
    def test_a_comparison_pair_is_not_read_as_a_placeholder(self, expr):
        """`<` before a later `>` is Solidity, not an authoring note. (#3857)

        "Angle brackets containing a space" matched every expression holding a
        `<` and a later `>`, because the span between two comparison operators
        is full of spaces. A bounded loop plus a threshold comparison is the
        single most common shape a real invariant takes, and the rejection was
        quiet: the expression came back EMPTY, which is indistinguishable in
        `invariants.json` from an invariant nobody wrote. The author was also
        told their expression held a placeholder, which was false.
        """
        from audit_core.phases.p2_threat_modeling.invariant_expressions import (
            expression_defect,
        )

        assert expression_defect(expr) == ""

    @pytest.mark.parametrize("expr", [
        "uint256 b = t.x(); <mutate the pool>; assertGe(t.x(), b, 'fell');",
        "assertGe(target.<amount | shares>(), 0);",
        "assertGe(target.stake(), <the caller's stake>);",
        "assertTrue(<some invariant about fees>);",
    ])
    def test_a_real_placeholder_is_still_rejected(self, expr):
        """The narrowing must not cost the detection it exists for. (#3857)"""
        from audit_core.phases.p2_threat_modeling.invariant_expressions import (
            expression_defect,
        )

        assert "placeholder" in expression_defect(expr)

    def test_a_new_id_with_a_loop_expression_lands_populated(self):
        """One proposal must not appear in both `applied` and `skipped`. (#3857)

        Reported as a separate self-collision — the record created, then the
        expression write skipped by the non-`replace` guard against the record
        just created. It is the same defect: the loop expression was falsely
        rejected as a placeholder, so the insert path recorded the invariant
        with `expression: ""` AND logged the rejection, putting one id in both
        lists. The insert path always carried the expression through; there was
        nothing to carry.
        """
        art = {"accounting": [
            {"id": "inv-existing", "statement": "s", "expression": ""},
        ]}
        out = apply_invariant_expressions(art, {"proposals": [{
            "invariantId": "inv-new-id",
            "statement": "a brand new invariant nobody extracted",
            "category": "accounting",
            "expression": self.LOOP_AND_THRESHOLD,
        }]})

        applied = {a["invariantId"] for a in out["applied"]}
        skipped = {s["invariantId"] for s in out["skipped"]}
        assert applied == {"inv-new-id"}
        assert not applied & skipped, "one proposal landed in both lists"
        row = next(r for r in art["accounting"] if r["id"] == "inv-new-id")
        assert row["expression"] == self.LOOP_AND_THRESHOLD

    def test_unbalanced_delimiters_are_rejected(self):
        from audit_core.phases.p2_threat_modeling.invariant_expressions import (
            expression_defect,
        )

        assert "unbalanced" in expression_defect('assertGe(t.f(, 0, "x");')

    def test_a_statement_sequence_that_asserts_nothing_is_rejected(self):
        from audit_core.phases.p2_threat_modeling.invariant_expressions import (
            expression_defect,
        )

        assert "assertion" in expression_defect("uint256 x = t.f();")
        # ...but a bare predicate needs none: halmos wraps it in assertTrue.
        assert expression_defect("t.a() == t.b()") == ""

    def test_expect_revert_is_the_assertion_an_authorization_scenario_carries(
        self,
    ):
        """`vm.expectRevert()` is a Foundry assertion — it fails the test when
        the next call does not revert — and the scenario it appears in is the
        shape `_SCHEMA_HINT` prints as canonical. The gate looked only for
        `assert*(` / `require(`, so it rejected its own documented example: on
        the reporting target 40 of 41 proposals were refused and 87 of 95
        invariants were authorization properties. `invariant_suite` renders the
        shape into `function test_X() public { vm.prank(…); vm.expectRevert();
        target.f(); }`, so nothing downstream ever needed the change. (#3712)"""
        from audit_core.phases.p2_threat_modeling.invariant_expressions import (
            _SCHEMA_HINT,
            expression_defect,
        )

        canonical = "vm.prank(notOwner); vm.expectRevert(); target.setFee(1);"
        assert canonical in _SCHEMA_HINT["expression"], (
            "the documented example moved; pin whatever the docs now print"
        )
        assert expression_defect(canonical) == ""
        assert expression_defect(
            "vm.prank(address(0xBAD)); vm.expectRevert(); "
            "target.setUnbondingFee(100);"
        ) == ""
        # The gate still bites: a sequence that only reads state asserts
        # nothing, whatever cheatcodes precede it.
        assert "assertion" in expression_defect(
            "vm.prank(bob); uint256 x = target.fee();")

    def test_a_new_record_is_inserted_without_the_bad_expression(self):
        """An invariant with a statement and no expression is honest (#3567)
        and stays on the worklist; storing the placeholder would retire it."""
        rows: list = []
        out = apply_invariant_expressions(_art(rows), {"proposals": [
            {"invariantId": "inv-new", "statement": "shares never shrink",
             "category": "accounting", "expression": self.PLACEHOLDER},
        ]})
        assert out["inserted"][0]["expression"] == ""
        assert any("rejected" in s["reason"] for s in out["skipped"])


class TestPublicMembersResolvePerLocus:
    """#3745 — every task carried ONE contract's members, on every target.

    `prepare_invariant_expression_tasks` built the list once from
    `fingerprint.primaryContract` and handed the same list to every task, while
    the instruction string told the author "name only members that exist (see
    context.publicMembers)". On an eleven-root pnpm monorepo all 36 tasks
    carried `TrackAndTrace`'s 29 members; the invariants were about
    `ProxyTemplateRegistry`, `PolicyRegistry`, `ProxyFactory` and
    `VersionedUpgradeableBeacon`, and `addTemplate`, `insertPolicy` and
    `proxyOwner` appeared in no task at all. An author obeying the instruction
    writes an expression against members of a contract it is not testing, p5
    fails to compile it and drops it silently, which is the exact failure this
    whole pass exists to prevent.
    """

    ALPHA = """pragma solidity 0.8.20;
contract Alpha {
    uint256 public alphaCount;
    function alphaOnly(uint256 x) external { alphaCount = x; }
}
"""
    BETA = """pragma solidity 0.8.20;
contract Beta {
    uint256 public betaTotal;
    function betaOnly(uint256 x) external { betaTotal = x; }
}
"""

    def _repo(self, tmp_path):
        """Two contracts under two build roots, as a monorepo has them."""
        for pkg, name, body in (("alpha", "Alpha", self.ALPHA),
                                ("beta", "Beta", self.BETA)):
            d = tmp_path / "contracts" / pkg / "contracts"
            d.mkdir(parents=True)
            (d / f"{name}.sol").write_text(body)
        return tmp_path

    def _art(self):
        return _art([
            {"id": "inv-a", "description": "only owner calls alphaOnly",
             "category": "authorization", "related": ["owner", "Alpha.alphaOnly"]},
            {"id": "inv-b", "description": "only owner calls betaOnly",
             "category": "authorization",
             # The shape `spec_reconstruction` writes, truncated at the first
             # dot by `locus_from_related`.
             "related": ["owner", "betaOnly (contracts/beta/contracts/Beta.sol)"]},
            {"id": "inv-enum", "description": "an enum property",
             "category": "state-machine", "related": ["Status.active"]},
        ])

    def _tasks(self, tmp_path):
        out = prepare_invariant_expression_tasks(
            self._art(), repo=self._repo(tmp_path))
        return {t["invariantId"]: t for t in out["tasks"]}

    def test_each_task_gets_its_own_contracts_members(self, tmp_path):
        tasks = self._tasks(tmp_path)
        assert tasks["inv-a"]["context"]["publicMembers"] == [
            "alphaOnly", "alphaCount"]
        assert tasks["inv-b"]["context"]["publicMembers"] == [
            "betaOnly", "betaTotal"]

    def test_no_task_offers_another_contracts_members(self, tmp_path):
        tasks = self._tasks(tmp_path)
        assert "alphaOnly" not in tasks["inv-b"]["context"]["publicMembers"]
        assert "betaOnly" not in tasks["inv-a"]["context"]["publicMembers"]

    def test_the_list_says_which_contract_it_came_from(self, tmp_path):
        tasks = self._tasks(tmp_path)
        assert tasks["inv-a"]["context"]["publicMembersOf"] == "Alpha"
        assert tasks["inv-b"]["context"]["publicMembersOf"] == "Beta"

    def test_an_unresolvable_locus_says_so_instead_of_substituting(self, tmp_path):
        """A silent substitution is what made this invisible for ten runs."""
        task = self._tasks(tmp_path)["inv-enum"]
        assert task["context"]["publicMembers"] == []
        assert task["context"]["publicMembersOf"] == ""
        assert "EMPTY for this task" in task["instructions"]
        assert "No other contract's members have been substituted" in (
            task["instructions"])

    def test_a_resolved_task_carries_no_warning(self, tmp_path):
        assert "EMPTY" not in self._tasks(tmp_path)["inv-a"]["instructions"]

    def test_target_type_covers_only_an_invariant_with_no_locus(self, tmp_path):
        """The operator's explicit override, and nothing wider."""
        repo = self._repo(tmp_path)
        out = prepare_invariant_expression_tasks(
            _art([{"id": "inv-none", "description": "d"},
                  {"id": "inv-enum", "description": "d",
                   "related": ["Status.active"]}]),
            repo=repo, fallback_contract="Alpha")
        tasks = {t["invariantId"]: t for t in out["tasks"]}
        assert tasks["inv-none"]["context"]["publicMembersOf"] == "Alpha"
        assert tasks["inv-enum"]["context"]["publicMembers"] == []


class TestContractFromLocus:
    """The three locus shapes the pipeline actually writes. (#3745)"""

    def test_the_shapes(self):
        from audit_core.phases.p2_threat_modeling.invariant_expressions import (
            contract_from_locus,
        )

        assert contract_from_locus("MochiVault") == "MochiVault"
        assert contract_from_locus("MochiVault.borrow") == "MochiVault"
        # What `spec_reconstruction` writes, and what survives the truncation
        # `locus_from_related` applies to it.
        assert contract_from_locus(
            "grantRole (contracts/contracts-registry/contracts/"
            "ProxyTemplateRegistry.sol)") == "ProxyTemplateRegistry"
        assert contract_from_locus(
            "grantRole (contracts/contracts-registry/contracts/"
            "ProxyTemplateRegistry") == "ProxyTemplateRegistry"
        # What a p4 review lane records in `source`.
        assert contract_from_locus("Vault.sol:42") == "Vault"
        assert contract_from_locus("src/Vault.sol:42") == "Vault"

    def test_a_locus_that_names_no_contract_yields_nothing(self):
        from audit_core.phases.p2_threat_modeling.invariant_expressions import (
            contract_from_locus,
        )

        assert contract_from_locus("") == ""
        assert contract_from_locus("   ") == ""
        assert contract_from_locus("the deposit path, generally") == ""
