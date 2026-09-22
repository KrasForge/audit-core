"""Phase 5 owes a decision on every invariant it derived. (#3733)

The tool ledger already enforces "run / N/A / skipped" per tool. Nothing
enforced the same thing per PROPERTY, and the gap is not cosmetic: measured
across ten engagements, 983 invariants carried 2 expressions and
``invariant_suite`` encoded 0 of 2705 properties, so every fuzz campaign that
ran decided nothing — and every phase still closed green, because closure
counted tools. A campaign that checks 174 properties and one that emits 174
``revert("not implemented")`` stubs are indistinguishable on a tool tally.
"""

from __future__ import annotations

import json

from audit_core.phase_closure import (
    PROPERTY_PHASE,
    closure,
    discover_properties,
    record_property,
    record_run,
    seed_properties,
)
from audit_core.validate import _check_undecided_properties


def _p5_started(out, monkeypatch):
    """Make p5 look like it ran, so `started` is true and closure is measured.

    conftest turns the phase gate off for the suite at large; `record_run`
    no-ops in that state, so this check needs it explicitly back on.
    """
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")
    record_run(out, "test_results", status="ran")


class TestSeeding:
    def test_discovers_the_consolidated_set(self, tmp_path):
        d = tmp_path / "p5_dynamic_analysis"
        d.mkdir(parents=True)
        (d / "invariants-consolidated.json").write_text(json.dumps({
            "invariants": [{"id": "INV-A"}, {"id": "INV-B"}, {"id": "INV-A"}],
        }))
        source, ids = discover_properties(tmp_path)
        assert source.endswith("invariants-consolidated.json")
        assert ids == ("INV-A", "INV-B"), "ids must be deduped and sorted"

    def test_falls_back_to_the_p2_categories(self, tmp_path):
        d = tmp_path / "p2_threat_modeling"
        d.mkdir(parents=True)
        (d / "invariants.json").write_text(json.dumps({
            "accounting": [{"id": "INV-SOL-01"}],
            "authorization": [{"id": "INV-AC-01"}],
            "coverageLimitation": "not a list of invariants",
        }))
        source, ids = discover_properties(tmp_path)
        assert source.endswith("p2_threat_modeling/invariants.json")
        assert ids == ("INV-AC-01", "INV-SOL-01")

    def test_a_run_with_no_invariants_owes_nothing(self, tmp_path):
        assert discover_properties(tmp_path) == ("", ())

    def test_reseeding_unions_rather_than_replaces(self, tmp_path):
        seed_properties(tmp_path, ids=("INV-A", "INV-B"))
        seed_properties(tmp_path, ids=("INV-C",))
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert rep.properties["expected"] == 3, (
            "a later consolidation must not shrink the denominator a phase is "
            "measured against")


class TestClosureGates:
    def test_an_undecided_invariant_blocks_p5(self, tmp_path, monkeypatch):
        _p5_started(tmp_path, monkeypatch)
        seed_properties(tmp_path, ids=("INV-A", "INV-B"))
        record_property(tmp_path, "INV-A", state="holds", evidence="campaign")
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert rep.properties["undecided"] == ("INV-B",)
        assert not rep.properties["closed"]

    def test_every_terminal_state_closes_the_property(self, tmp_path):
        seed_properties(tmp_path, ids=("H", "V", "U"))
        record_property(tmp_path, "H", state="holds", evidence="512 runs")
        record_property(tmp_path, "V", state="violated", evidence="shrunk to 2 calls")
        record_property(tmp_path, "U", state="undecidable",
                        blocker="needs a signed RedStone payload")
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert rep.properties["closed"]
        assert rep.properties["holds"] == ("H",)
        assert rep.properties["violated"] == ("V",)
        assert rep.properties["undecidable"] == ("U",)
        assert rep.properties["decided"] == 3

    def test_a_phase_with_no_registered_invariants_still_closes(self, tmp_path):
        """This must not wedge ledgers written before the gate existed."""
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert rep.properties["closed"]
        assert rep.properties["expected"] == 0

    def test_only_p5_carries_property_debt(self, tmp_path):
        seed_properties(tmp_path, ids=("INV-A",))
        for rep in closure(tmp_path):
            if rep.phase != PROPERTY_PHASE:
                assert rep.properties == {}, (
                    f"{rep.phase} must not inherit p5's property debt")

    def test_recording_an_unseeded_property_still_counts_it(self, tmp_path):
        """Recording must never be able to shrink what is owed."""
        record_property(tmp_path, "INV-ORPHAN", state="holds", evidence="x")
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert rep.properties["expected"] == 1
        assert rep.properties["closed"]


class TestHonestyRequirements:
    def test_undecidable_demands_a_named_blocker(self, tmp_path):
        try:
            record_property(tmp_path, "INV-A", state="undecidable")
        except ValueError as exc:
            assert "blocker" in str(exc)
        else:
            raise AssertionError(
                "an undecidable property with no blocker is indistinguishable "
                "from one nobody tried to decide")

    def test_violated_demands_its_counterexample(self, tmp_path):
        try:
            record_property(tmp_path, "INV-A", state="violated")
        except ValueError as exc:
            assert "counterexample" in str(exc) or "evidence" in str(exc)
        else:
            raise AssertionError("a violation must carry its evidence")

    def test_an_unknown_state_is_refused(self, tmp_path):
        try:
            record_property(tmp_path, "INV-A", state="probably-fine")
        except ValueError as exc:
            assert "unknown property state" in str(exc)
        else:
            raise AssertionError("only the three terminal states are recordable")


class TestValidate:
    def test_undecided_properties_are_an_error_not_a_warning(self, tmp_path, monkeypatch):
        _p5_started(tmp_path, monkeypatch)
        seed_properties(tmp_path, ids=("INV-A", "INV-B"))
        record_property(tmp_path, "INV-A", state="holds", evidence="campaign")
        issues = _check_undecided_properties(tmp_path)
        assert len(issues) == 1
        assert issues[0].severity == "error", (
            "this is a false coverage claim, not a staffing question")
        assert "INV-B" in issues[0].message
        assert "UNTESTED" in issues[0].message

    def test_a_fully_decided_phase_is_clean(self, tmp_path, monkeypatch):
        _p5_started(tmp_path, monkeypatch)
        seed_properties(tmp_path, ids=("INV-A",))
        record_property(tmp_path, "INV-A", state="undecidable",
                        blocker="needs the Diamond fixture")
        assert _check_undecided_properties(tmp_path) == []

    def test_a_phase_that_never_ran_is_not_nagged(self, tmp_path):
        seed_properties(tmp_path, ids=("INV-A",))
        assert _check_undecided_properties(tmp_path) == []


class TestOriginIdAliasing:
    """`consolidate_invariants` renumbers; decisions must still land. (#3733)"""

    def _consolidated(self, tmp_path):
        d = tmp_path / "p5_dynamic_analysis"
        d.mkdir(parents=True, exist_ok=True)
        (d / "invariants-consolidated.json").write_text(json.dumps({
            "invariants": [
                {"id": "INV-001", "sources": [
                    {"artifact": "p2", "id": "INV-AC-07"},
                    {"artifact": "p4", "id": "M-07"},
                ]},
                {"id": "INV-002", "sources": [{"artifact": "p2", "id": "INV-LIQ-01"}]},
            ],
        }))

    def test_a_decision_on_the_origin_id_closes_the_merged_property(self, tmp_path):
        self._consolidated(tmp_path)
        seed_properties(tmp_path)
        # The auditor reasons about INV-AC-07; the merge called it INV-001.
        out = record_property(tmp_path, "INV-AC-07", state="holds", evidence="campaign")
        assert out["invariant"] == "INV-AC-07", (
            "the record is keyed by the id the auditor used, so two origin ids "
            "merged into one consolidated record cannot clobber each other")
        assert out["resolvesTo"] == "INV-001"
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert "INV-001" not in rep.properties["undecided"], (
            "a decision recorded under the id the human used must not orphan "
            "against a denominator that renumbered")
        assert rep.properties["undecided"] == ("INV-002",)

    def test_any_contributing_id_resolves(self, tmp_path):
        self._consolidated(tmp_path)
        seed_properties(tmp_path)
        out = record_property(tmp_path, "M-07", state="holds", evidence="x")
        assert out["resolvesTo"] == "INV-001"

    def test_the_consolidated_id_still_works_directly(self, tmp_path):
        self._consolidated(tmp_path)
        seed_properties(tmp_path)
        out = record_property(tmp_path, "INV-002", state="holds", evidence="x")
        assert out["invariant"] == "INV-002"
        assert "resolvesTo" not in out

    def test_no_consolidated_artefact_means_no_aliasing(self, tmp_path):
        out = record_property(tmp_path, "INV-AC-07", state="holds", evidence="x")
        assert out["invariant"] == "INV-AC-07"


class TestMergedRecordsDoNotClobber:
    """`consolidate_invariants` merges many semantic invariants into one record.

    All seven `INV-AC-*` on a real run resolved to a single `INV-021`. Keying
    the ledger by the resolution made each write overwrite the last — and the
    order that actually happened replaced a `violated` with a `holds`, losing
    the one verdict that matters most. (#3733)
    """

    def _merged(self, tmp_path):
        d = tmp_path / "p5_dynamic_analysis"
        d.mkdir(parents=True, exist_ok=True)
        (d / "invariants-consolidated.json").write_text(json.dumps({
            "invariants": [{"id": "INV-021", "sources": [
                {"artifact": "p2", "id": "INV-AC-01"},
                {"artifact": "p2", "id": "INV-AC-10"},
            ]}],
        }))

    def test_a_pass_cannot_overwrite_a_violation(self, tmp_path):
        self._merged(tmp_path)
        seed_properties(tmp_path)
        record_property(tmp_path, "INV-AC-10", state="violated", evidence="seized")
        record_property(tmp_path, "INV-AC-01", state="holds", evidence="campaign")
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert rep.properties["violated"] == ("INV-AC-10",), (
            "the violation must survive a later pass on a merged record")
        assert rep.properties["holds"] == ("INV-AC-01",)

    def test_a_merged_record_with_both_verdicts_is_flagged(self, tmp_path):
        self._merged(tmp_path)
        seed_properties(tmp_path)
        record_property(tmp_path, "INV-AC-10", state="violated", evidence="seized")
        record_property(tmp_path, "INV-AC-01", state="holds", evidence="campaign")
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert rep.properties["conflicting"] == ("INV-021",), (
            "one consolidated record holding both a pass and a violation is a "
            "real disagreement, not a tie to break by write order")

    def test_one_decision_closes_the_record_it_resolves_to(self, tmp_path):
        self._merged(tmp_path)
        seed_properties(tmp_path)
        record_property(tmp_path, "INV-AC-01", state="holds", evidence="x")
        rep = next(r for r in closure(tmp_path) if r.phase == PROPERTY_PHASE)
        assert rep.properties["undecided"] == ()
        assert rep.properties["closed"]
