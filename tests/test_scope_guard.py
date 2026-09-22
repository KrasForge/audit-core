"""No artifact may point at a path the engagement excluded. (#3521)

Three issues from one engagement are the same mistake in three modules:
`scope_recon` selected the generated `build/` duplicate (#3498), Phase 3 kept
863 findings on it and dropped the in-scope ones (#3514), and
`review_workspace` anchored its whole attack checklist to it — after which
`prepare_finding_proposals` inherited the anchors and **40 of 40 tasks**
addressed paths that do not survive the target's own `make clean`.

This is the check that catches the next one.
"""

from __future__ import annotations

from audit_core.scope_guard import (
    out_of_scope_references,
    stamp_scope_violations,
)

SCOPE = {
    "inScope": ["gost/test/swivel/Swivel.sol"],
    "outOfScope": ["gost/build/"],
}


class TestItFindsTheReference:
    def test_the_reported_shape(self):
        data = {"attackChecklist": [
            {"contract": "gost/build/swivel/Swivel.sol", "objective": 1},
            {"contract": "gost/test/swivel/Swivel.sol", "objective": 2},
        ]}
        hits = out_of_scope_references(data, SCOPE)
        assert len(hits) == 1
        assert hits[0]["path"] == "gost/build/swivel/Swivel.sol"
        assert hits[0]["at"] == "attackChecklist[0].contract"
        assert "scope.outOfScope" in hits[0]["reason"]

    def test_a_locator_with_a_line_range_is_matched(self):
        hits = out_of_scope_references(
            {"locus": "gost/build/A.sol:120-140"}, SCOPE)
        assert len(hits) == 1

    def test_an_in_scope_artifact_is_clean(self):
        assert out_of_scope_references(
            {"a": "gost/test/swivel/Swivel.sol"}, SCOPE) == []

    def test_no_declared_exclusions_means_no_check(self):
        assert out_of_scope_references({"a": "gost/build/A.sol"}, {}) == []
        assert out_of_scope_references({"a": "gost/build/A.sol"}, None) == []


class TestItDoesNotFireOnNonSourceStrings:
    def test_prose_mentioning_a_filename_is_not_a_reference(self):
        data = {"note": "the gost/build/ tree is a generated copy"}
        assert out_of_scope_references(data, SCOPE) == []

    def test_a_non_source_suffix_is_not_a_reference(self):
        # #3290 anchors engagement-level findings at the artefact that
        # evidences them; those are provenance, not a claim about a contract.
        assert out_of_scope_references(
            {"file": "gost/build/report.json"}, SCOPE) == []

    def test_a_bare_directory_is_not_a_reference(self):
        assert out_of_scope_references({"dir": "gost/build/"}, SCOPE) == []


class TestItReportsAndNeverDrops:
    def test_the_payload_survives_intact(self):
        data = {"tasks": [{"target": "gost/build/A.sol"}]}
        out = stamp_scope_violations(data, SCOPE)
        assert out["tasks"] == data["tasks"], "a wiring bug must not lose coverage"

    def test_the_violation_is_recorded_with_a_count(self):
        out = stamp_scope_violations({"a": "gost/build/A.sol"}, SCOPE)
        assert out["scopeViolations"]["count"] == 1
        assert "recorded rather than removed" in out["scopeViolations"]["note"]

    def test_a_clean_artifact_gains_no_key(self):
        out = stamp_scope_violations({"a": "gost/test/swivel/Swivel.sol"}, SCOPE)
        assert "scopeViolations" not in out

    def test_the_input_is_not_mutated(self):
        data = {"a": "gost/build/A.sol"}
        stamp_scope_violations(data, SCOPE)
        assert "scopeViolations" not in data

    def test_a_non_mapping_payload_is_a_no_op(self):
        assert stamp_scope_violations([1, 2], SCOPE) == [1, 2]  # type: ignore[arg-type]

    def test_re_stamping_does_not_compound(self):
        once = stamp_scope_violations({"a": "gost/build/A.sol"}, SCOPE)
        twice = stamp_scope_violations(once, SCOPE)
        assert twice["scopeViolations"]["count"] == 1

    def test_a_stale_block_is_cleared_when_the_violation_is_gone(self):
        """A corrected re-run must produce a corrected artefact. (#3840)

        `scopeViolations` is derived state, recomputed from the payload at
        every write, and `_walk` deliberately never descends into it -- so the
        no-hits branch returning `data` untouched meant nothing could ever
        clear a block an earlier write had left. A producer that merges into an
        existing artefact carried it for the life of the run: after the #3839
        needle bug was fixed and the tool re-run through the CLI,
        fingerprint.json still showed the two false violations, which is the
        state `validate` reads to decide whether a mid-run fix landed.
        """
        stale = stamp_scope_violations({"a": "gost/build/A.sol"}, SCOPE)
        assert stale["scopeViolations"]["count"] == 1
        corrected = dict(stale, a="gost/test/swivel/Swivel.sol")
        out = stamp_scope_violations(corrected, SCOPE)
        assert "scopeViolations" not in out
        # …without mutating the caller's dict, as everywhere else here.
        assert "scopeViolations" in corrected


class TestTheProposalsRefuseTheBadAnchor:
    """40 of 40 tasks pointed at the excluded tree. Refusing to emit one
    surfaces the bug at the first task rather than the fortieth."""

    def _prepare(self, scope):
        from audit_core.phases.p4_manual_review.finding_proposals import (
            prepare_finding_proposal_tasks,
        )
        workspace = {"attackChecklist": [
            {"contract": "gost/build/swivel/Swivel.sol", "objective": 1,
             "objectiveLabel": "steal funds", "relevant": True},
            {"contract": "gost/test/swivel/Swivel.sol", "objective": 2,
             "objectiveLabel": "brick the vault", "relevant": True},
        ]}
        return prepare_finding_proposal_tasks({}, workspace, scope=scope)

    def test_the_excluded_anchor_yields_no_task(self):
        out = self._prepare(SCOPE)
        assert [t["target"] for t in out["tasks"]] == ["gost/test/swivel/Swivel.sol"]

    def test_the_refusal_is_explained(self):
        notes = self._prepare(SCOPE)["notes"]
        assert "scope.outOfScope" in notes
        assert "upstream wiring bug" in notes
        assert "gost/build/swivel/Swivel.sol" in notes

    def test_without_a_scope_nothing_is_refused(self):
        assert len(self._prepare(None)["tasks"]) == 2
