"""#3608-#3611 — four defects at a phase boundary, from the Web3Bugs 042 run.

Each is a decision made correctly in one phase that could not reach the phase
that had to act on it: a hand-authored PoC with no route to `poc.verified`, a
coverage refusal carried as English truncated at 8 ids, a severity vocabulary
declared in four places and enforced against a fifth, and a mechanism axis whose
matches were substrings of ordinary English.
"""

from __future__ import annotations

import json

import pytest

from audit_core.exploit_chaining import OFF_LADDER_LABELS
from audit_core.models import ExploitCandidate, effective_severity
from audit_core.phases.p4_manual_review.lane_convergence import (
    MECHANISM_SCORE_CHARS,
    mechanism_signature,
)
from audit_core.phases.p4_manual_review.manual_findings import _OFF_LADDER
from audit_core.phases.p6_exploit_development.manual_exploit_development import (
    _build_poc,
    written_poc_path,
)
from audit_core.phases.p6_exploit_development.semi_automated_validation import (
    check_poc_compilation,
    run_poc_tests,
)
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    categorise_impact,
)
from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
    assign_severity,
)
from audit_core.phases.p7_severity_triage.severity_proposals import (
    GRADEABLE_LABELS,
    VERDICT_LABELS,
    apply_severity_decisions,
    schema_hint,
)
from audit_core.phases.p8_reporting.automated_report_prep import (
    partition_reportable,
)
from audit_core.severity_rubrics import tiers_for
from audit_core.validate import validate_audit_output

# ── #3608: a hand-authored PoC could never reach `poc.verified` ─────────────


def _scaffolded(tmp_path, *, write_sibling: bool) -> ExploitCandidate:
    poc = tmp_path / "test" / "audit-core-poc"
    poc.mkdir(parents=True)
    rel = "test/audit-core-poc/Exploit_CAND_001.t.sol"
    (tmp_path / f"{rel}.scaffold").write_text(
        'contract X { function test_e() public { revert("PoC not implemented"); } }')
    if write_sibling:
        (tmp_path / rel).write_text(
            "contract X { function test_e() public { assertTrue(true); } }")
    return ExploitCandidate(
        id="CAND-001", title="t", pocScaffoldPath=f"{rel}.scaffold")


class TestTheRenameTheToolAsksForIsHonoured:

    def test_the_written_sibling_wins(self, tmp_path):
        """The tool prints "rename it to `.t.sol` once the exploit is written",
        and the renamed file was invisible to the very check that instruction
        serves — `pocScaffoldPath` still named the `.scaffold`. On the reported
        run 9 hand-authored PoCs and 56 passing tests covering 72 of 95
        findings all landed `verified: false`, and p7 capped 27 severities for
        want of a PoC."""
        cand = _scaffolded(tmp_path, write_sibling=True)
        runs = run_poc_tests([cand], tmp_path, skip_tools=True)
        assert runs[0].status != "not-implemented"
        assert runs[0].path.endswith(".t.sol")

    def test_an_unrenamed_scaffold_still_reads_as_unimplemented(self, tmp_path):
        cand = _scaffolded(tmp_path, write_sibling=False)
        runs = run_poc_tests([cand], tmp_path, skip_tools=True)
        assert runs[0].status == "not-implemented"

    def test_compilation_honours_the_rename_too(self, tmp_path):
        """Or a written PoC is reported uncompilable for the same reason it was
        reported unrun."""
        cand = _scaffolded(tmp_path, write_sibling=True)
        res = check_poc_compilation([cand], tmp_path, skip_tools=True)
        assert res[0].status != "not-implemented"

    def test_written_poc_path_prefers_the_sibling(self, tmp_path):
        _scaffolded(tmp_path, write_sibling=True)
        rel = "test/audit-core-poc/Exploit_CAND_001.t.sol"
        assert written_poc_path(f"{rel}.scaffold", tmp_path) == rel

    def test_written_poc_path_leaves_a_plain_path_alone(self, tmp_path):
        assert written_poc_path("test/p6/Mine.t.sol", tmp_path) == (
            "test/p6/Mine.t.sol")

    def test_a_missing_sibling_keeps_the_scaffold_path(self, tmp_path):
        _scaffolded(tmp_path, write_sibling=False)
        rel = "test/audit-core-poc/Exploit_CAND_001.t.sol"
        assert written_poc_path(f"{rel}.scaffold", tmp_path) == f"{rel}.scaffold"


class TestAHandAuthoredPocCanBeBound:

    def test_poc_path_wins_over_the_generated_scaffold(self, tmp_path):
        """`promote_to_exploit_candidate` took findingId / lane / title /
        severity / attackPath / readyForPoc and no PoC path, and no other p4 or
        p6 recorder had one either. There was no supported route at all."""
        (tmp_path / "test" / "p6").mkdir(parents=True)
        (tmp_path / "test/p6/Mine.t.sol").write_text(
            "contract M { function test_x() public {} }")
        cand = ExploitCandidate(
            id="CAND-002", title="t",
            pocScaffoldPath="test/audit-core-poc/Exploit_CAND_002.t.sol.scaffold",
            pocPath="test/p6/Mine.t.sol")
        runs = run_poc_tests([cand], tmp_path, skip_tools=True)
        assert runs[0].path == "test/p6/Mine.t.sol"
        assert runs[0].status != "not-implemented"

    def test_the_recorder_accepts_it(self, tmp_path):
        from audit_core.phases.p4_manual_review.manual_findings import (
            promote_to_exploit_candidate,
        )

        res = promote_to_exploit_candidate(
            tmp_path, findingId="F-1", title="t", severity="high",
            attackPath="p", pocPath="test/p6/Mine.t.sol")
        assert res.candidates[0].pocPath == "test/p6/Mine.t.sol"

    def test_the_promoted_finding_points_at_the_written_poc(self, tmp_path):
        (tmp_path / "test" / "p6").mkdir(parents=True)
        (tmp_path / "test/p6/Mine.t.sol").write_text(
            "contract M { function test_x() public { assertTrue(true); } }")
        poc = _build_poc(
            {"id": "CAND-003", "pocScaffoldPath": "test/p6/Mine.t.sol"},
            tmp_path)
        assert poc.scaffold is False
        assert poc.command


# ── #3609: a coverage refusal that could not cross the phase boundary ───────


_LEAD = {"id": "CAND-107", "title": "ibRatioNeverZero", "sourcePhase": "5.x"}
_REAL = {"id": "CAND-001", "title": "reentrancy in withdraw",
         "classification": "theft", "rootCause": "state write after call",
         "sourcePhase": "p4"}


class TestTheLeadExclusionIsMachineReadable:

    def test_every_lead_is_recorded_not_just_eight(self):
        """The prose note truncates at 8 and `SeverityPrepFindings` had no
        field for the set, so 17 of 25 ids were unrecoverable from the artefact
        by any reader."""
        leads = [{**_LEAD, "id": f"CAND-{i}"} for i in range(200, 225)]
        not_graded: list[dict] = []
        graded = categorise_impact(
            [*leads, _REAL], None, [], not_graded)
        assert len(graded) == 1
        assert len(not_graded) == 25
        assert {r["id"] for r in not_graded} == {c["id"] for c in leads}
        assert all(r["reason"] for r in not_graded)

    def test_a_graded_finding_is_not_listed(self):
        not_graded: list[dict] = []
        categorise_impact([_REAL], None, [], not_graded)
        assert not_graded == []

    def test_triage_honours_the_exclusion(self):
        """Two tools, one run, opposite conclusions about the same 25 ids: the
        default path graded each lead `Medium` because `prep_map` missed, which
        is #3448's 22% inflation reappearing one phase downstream."""
        triaged = assign_severity(
            {"findings": [], "notGraded": [{"id": "CAND-107", "reason": "lead"}]},
            {"findings": []},
            {"findings": [_LEAD, _REAL]},
        )
        by_id = {t.id: t for t in triaged}
        assert by_id["CAND-107"].recordKind == "lead"
        assert by_id["CAND-107"].severity == ""
        assert by_id["CAND-001"].recordKind == "finding"

    def test_a_lead_is_marked_never_dropped(self):
        triaged = assign_severity(
            {"findings": [], "notGraded": [{"id": "CAND-107", "reason": "lead"}]},
            {"findings": []}, {"findings": [_LEAD]})
        assert [t.id for t in triaged] == ["CAND-107"]

    def test_a_lead_is_not_a_real_finding(self):
        from audit_core.models import TriagedFindings

        triaged = assign_severity(
            {"findings": [], "notGraded": [{"id": "CAND-107", "reason": "lead"}]},
            {"findings": []}, {"findings": [_LEAD, _REAL]})
        assert [f.id for f in TriagedFindings(findings=triaged).realFindings] == [
            "CAND-001"]

    def test_an_absent_notgraded_changes_nothing(self):
        triaged = assign_severity(
            {"findings": []}, {"findings": []}, {"findings": [_REAL]})
        assert triaged[0].recordKind == "finding"


# ── #3610: one severity enum against four other declarations ───────────────


class TestTheValidatorSpeaksTheSameVocabularyAsTheWriters:

    def test_one_declaration(self):
        assert _OFF_LADDER is OFF_LADDER_LABELS

    def test_a_platform_label_the_framework_writes_validates(self, tmp_path):
        p7 = tmp_path / "p7_severity_triage"
        p7.mkdir(parents=True)
        (p7 / "triaged-findings.json").write_text(json.dumps({"findings": [
            {"id": "F-1", "severity": "qa", "finalSeverity": "QA"},
            {"id": "F-2", "severity": "invalid", "finalSeverity": "invalid"},
            {"id": "F-3", "severity": "undetermined"},
        ]}))
        issues = validate_audit_output(tmp_path)["issues"]
        assert not [i for i in issues if "invalid severity" in i["message"]]
        assert not [i for i in issues if "invalid finalSeverity" in i["message"]]

    def test_a_genuine_typo_still_errors(self, tmp_path):
        p7 = tmp_path / "p7_severity_triage"
        p7.mkdir(parents=True)
        (p7 / "triaged-findings.json").write_text(json.dumps({"findings": [
            {"id": "F-1", "severity": "spicy"}]}))
        assert [i for i in validate_audit_output(tmp_path)["issues"]
                if "invalid severity" in i["message"]]


class TestTheApplyToolValidatesWhatItWrites:

    def _triaged(self, tmp_path, rows) -> object:
        p7 = tmp_path / "p7_severity_triage"
        p7.mkdir(parents=True, exist_ok=True)
        (p7 / "triaged-findings.json").write_text(json.dumps({"findings": rows}))
        return p7, {"findings": rows}

    def test_a_verdict_goes_to_recordkind_not_severity(self, tmp_path):
        """`not-a-finding` and `Not-A-Finding` appear nowhere in `src/`. They
        reached the artefact because this writer accepted any string, and
        `TriagedFinding` already carries `recordKind` for exactly this — two
        representations of one state, one off-ladder, produced 140 of the 192
        validator errors."""
        p7, tf = self._triaged(tmp_path, [{"id": "F-1", "severity": "medium"}])
        res = apply_severity_decisions(
            tf, [{"findingId": "F-1", "finalSeverity": "Not-A-Finding"}],
            output_dir=p7)
        assert res["apply"]["appliedCount"] == 1
        row = json.loads((p7 / "triaged-findings.json").read_text())["findings"][0]
        assert row["recordKind"] == "not-a-finding"
        assert row["severity"] == ""

    def test_a_duplicate_verdict_too(self, tmp_path):
        p7, tf = self._triaged(tmp_path, [{"id": "F-1", "severity": "medium"}])
        apply_severity_decisions(
            tf, [{"findingId": "F-1", "finalSeverity": "Duplicate"}],
            output_dir=p7)
        row = json.loads((p7 / "triaged-findings.json").read_text())["findings"][0]
        assert row["recordKind"] == "duplicate"

    def test_a_real_grade_still_lands_on_severity(self, tmp_path):
        p7, tf = self._triaged(tmp_path, [{"id": "F-1"}])
        apply_severity_decisions(
            tf, [{"findingId": "F-1", "finalSeverity": "High"}], output_dir=p7)
        row = json.loads((p7 / "triaged-findings.json").read_text())["findings"][0]
        assert row["severity"] == "high"
        assert "recordKind" not in row

    def test_a_platform_label_is_a_grade(self, tmp_path):
        p7, tf = self._triaged(tmp_path, [{"id": "F-1"}])
        apply_severity_decisions(
            tf, [{"findingId": "F-1", "finalSeverity": "QA"}], output_dir=p7)
        row = json.loads((p7 / "triaged-findings.json").read_text())["findings"][0]
        assert row["severity"] == "qa"

    def test_an_unrecognised_label_raises(self, tmp_path):
        """`add_finding` raises on an unmatched value and names the accepted
        set; this writer of the same field accepted anything."""
        p7, tf = self._triaged(tmp_path, [{"id": "F-1"}])
        with pytest.raises(ValueError, match="is not a severity"):
            apply_severity_decisions(
                tf, [{"findingId": "F-1", "finalSeverity": "spicy"}],
                output_dir=p7)

    def test_the_label_sets_are_disjoint(self):
        assert not (GRADEABLE_LABELS & set(VERDICT_LABELS))


# ── #3728: the verdict left behind in the field it arrived in ──────────────


class TestAVerdictLeavesNoSeverityFieldBehind:
    """#3610 routed the verdict to `recordKind` and blanked `severity`, but it
    left the literal `"not-a-finding"` in `finalSeverity` -- the field
    `effective_severity` resolves to and every downstream consumer reads.
    Following the tool's own schema hint therefore produced an artefact
    audit-core's own `validate` rejected, 18 times on the DeltaPrime run. The
    class above asserted `severity == ""` and never looked one field over,
    which is why the leak survived it."""

    def _triaged(self, tmp_path, rows) -> object:
        p7 = tmp_path / "p7_severity_triage"
        p7.mkdir(parents=True, exist_ok=True)
        (p7 / "triaged-findings.json").write_text(json.dumps({"findings": rows}))
        return p7, {"findings": rows}

    @pytest.mark.parametrize("label", ["not-a-finding", "Not-A-Finding",
                                       "duplicate", "invalid-finding"])
    def test_final_severity_is_cleared_too(self, tmp_path, label):
        p7, tf = self._triaged(tmp_path, [{"id": "F-1", "severity": "medium"}])
        apply_severity_decisions(
            tf, [{"findingId": "F-1", "finalSeverity": label}], output_dir=p7)
        row = json.loads((p7 / "triaged-findings.json").read_text())["findings"][0]
        assert row["severity"] == ""
        assert row["finalSeverity"] == "", \
            "the verdict must not survive in the field it arrived in"
        assert row["recordKind"] in {"not-a-finding", "duplicate"}

    def test_what_apply_writes_its_own_validator_accepts(self, tmp_path):
        """The end-to-end shape of the defect: apply, then validate."""
        p7, tf = self._triaged(tmp_path, [
            {"id": "F-1", "severity": "medium"},
            {"id": "F-2", "severity": "low"},
        ])
        apply_severity_decisions(tf, [
            {"findingId": "F-1", "finalSeverity": "not-a-finding"},
            {"findingId": "F-2", "finalSeverity": "High"},
        ], output_dir=p7)
        issues = validate_audit_output(tmp_path)["issues"]
        assert not [i for i in issues if "invalid finalSeverity" in i["message"]]

    def test_the_record_reads_as_closed_not_as_ungraded(self, tmp_path):
        """Blanking `finalSeverity` must not resurrect the record as an
        ungraded finding: the closure lives in `recordKind`, which is what p8
        partitions on FIRST."""
        p7, tf = self._triaged(tmp_path, [
            {"id": "F-1", "title": "setUp()", "severity": "medium"},
            {"id": "F-2", "title": "real bug", "severity": "low"},
        ])
        apply_severity_decisions(tf, [
            {"findingId": "F-1", "finalSeverity": "not-a-finding"},
            {"findingId": "F-2", "finalSeverity": "High"},
        ], output_dir=p7)
        rows = json.loads((p7 / "triaged-findings.json").read_text())["findings"]
        assert effective_severity(rows[0]) == "", \
            "a verdict must never be the record's authoritative severity"
        keep, excluded = partition_reportable(rows)
        assert [f["id"] for f in keep] == ["F-2"]
        assert [(e.findingId, e.reason, e.label) for e in excluded] == [
            ("F-1", "recordKind", "not-a-finding")]

    def test_the_receipt_still_says_what_it_did(self, tmp_path):
        """A closed record's row carries a blank `finalSeverity` now, so the
        receipt reports the `recordKind` it set instead of reading as a wiped
        grade."""
        p7, tf = self._triaged(tmp_path, [{"id": "F-1", "severity": "medium"}])
        res = apply_severity_decisions(
            tf, [{"findingId": "F-1", "finalSeverity": "not-a-finding"}],
            output_dir=p7)
        row = res["apply"]["applied"][0]
        assert row["recordKind"] == "not-a-finding"
        assert "recordKind" in row["setKeys"]


class TestTheSchemaHintMatchesThePlatform:

    def test_code4rena_has_no_low_tier(self):
        hint = schema_hint("code4rena")["finalSeverity"]
        assert "QA" in hint
        assert "| Low" not in hint
        assert "Critical" not in hint

    def test_sherlock_offers_invalid(self):
        assert "invalid" in schema_hint("sherlock")["finalSeverity"]

    def test_an_unknown_platform_falls_back(self):
        assert "Critical" in schema_hint("")["finalSeverity"]

    def test_tiers_come_from_the_rubric_matrix(self):
        assert tiers_for("code4rena") == ["High", "Medium", "QA"]


# ── #3611: a mechanism axis made of substring noise ────────────────────────


class TestTheMechanismAxisMatchesWords:

    @pytest.mark.parametrize("blob,term", [
        ("the caller receives no claim on the fee", "reentrancy"),
        ("the incentive consequence is argued below", "timing"),
        ("the gap and who loses. triggering costs gas", "storage-layout"),
        ("external, permissionless, calls vault.liquidate", "access-control"),
    ])
    def test_a_substring_of_ordinary_english_no_longer_fires(self, blob, term):
        """`cei` matched re**cei**ves, `sequence` matched con**sequence**,
        `gap` matched "the gap and who loses", `permission` matched
        **permission**less — the word for the ABSENCE of access control."""
        assert term not in mechanism_signature(blob)

    @pytest.mark.parametrize("blob,term", [
        ("classic reentrancy through the ERC777 callback", "reentrancy"),
        ("checks-effects-interactions is violated here", "reentrancy"),
        ("the deadline is unbounded, so the swap can be held", "timing"),
        ("the upgrade leaves no __gap and the storage layout collides",
         "storage-layout"),
        ("onlyOwner is missing on setOracle", "access-control"),
        ("the price feed is a spot price read", "oracle"),
    ])
    def test_the_real_term_still_fires(self, blob, term):
        assert term in mechanism_signature(blob)

    def test_a_stem_still_matches_its_inflections(self):
        assert "oracle" in mechanism_signature("the price is manipulated")
        assert "rounding" in mechanism_signature("the division truncates")

    def test_the_field_is_bounded(self):
        """Over 3,600 characters of DeFi prose the union of matched terms grows
        without bound: 26 of 41 clusters exceeded MAX_CLUSTER_MECHANISMS."""
        tail = "x " * 4000 + " reentrancy"
        assert "reentrancy" not in mechanism_signature(tail)
        assert len(tail) > MECHANISM_SCORE_CHARS

    def test_an_exact_duplicate_pair_gets_the_same_signature(self):
        """F-016 and F-085: same file, same line 200, same function
        `keeperFee`, same bug — split into two clusters at `convergence: 1`
        each because noise on both sides made the signatures disjoint."""
        a = mechanism_signature(
            "keeperFee is specified per asset class and never read",
            "triggerLiquidation pays its caller nothing, so no keeper ever "
            "calls it and undercollateralised vaults are never liquidated")
        b = mechanism_signature(
            "keeperFee dead code: liquidation incentive is never paid",
            "the keeper fee is configured but triggerLiquidation reads a "
            "different field, so the caller receives no claim on the fee")
        assert a & b or not (a and b), (sorted(a), sorted(b))


class TestDegenerateReachesTheFinding:

    def _annotated(self, tmp_path, findings):
        from audit_core.phases.p4_manual_review.lane_convergence import (
            run_lane_convergence,
        )

        p4 = tmp_path / "p4_manual_review"
        p4.mkdir(parents=True)
        (p4 / "findings.json").write_text(json.dumps({"findings": findings}))
        run_lane_convergence(p4)
        return json.loads((p4 / "findings.json").read_text())["findings"]

    def test_every_row_carries_the_flag(self, tmp_path):
        """`lane-convergence.json` self-flagged 26 of 41 clusters degenerate
        with a correct note, and 0 of 106 finding rows carried the key — so p6
        promotion and p7 ranking read `convergence: 5` unqualified."""
        rows = self._annotated(tmp_path, [
            {"id": "F-1", "lane": "access-control", "title": "a",
             "file": "src/V.sol", "line": 10, "severity": "high"},
            {"id": "F-2", "lane": "accounting", "title": "b",
             "file": "src/V.sol", "line": 12, "severity": "high"},
        ])
        assert all("degenerate" in r for r in rows), rows


# ── #3677: "run this file" is a pointer to a directory, not a proof ─────────


class TestThePocCommandNamesTheTest:

    def test_the_one_test_naming_the_candidate_narrows_the_command(self):
        from audit_core.phases.p6_exploit_development.semi_automated_validation import (  # noqa: E501
            _match_test_for,
        )

        source = (
            "contract W {\n"
            "  function test_F042_zeroBurnRedemptionIsReplayable() public {}\n"
            "  function test_F051_feeAccrualFloors() public {}\n"
            "}\n"
        )
        cand = ExploitCandidate(id="CAND-007", sourceId="F-042")
        assert _match_test_for(cand, source) == \
            "test_F042_zeroBurnRedemptionIsReplayable"

    def test_a_single_test_file_is_left_at_the_path(self):
        from audit_core.phases.p6_exploit_development.semi_automated_validation import (  # noqa: E501
            _match_test_for,
        )

        source = "contract W { function test_F042_only() public {} }"
        cand = ExploitCandidate(id="CAND-007", sourceId="F-042")
        assert _match_test_for(cand, source) == "", \
            "--match-path already selects exactly this test"

    def test_ambiguity_yields_nothing(self):
        # A command that runs the WRONG test is worse than one that runs too
        # many, so zero or several matches leave the file-level command.
        from audit_core.phases.p6_exploit_development.semi_automated_validation import (  # noqa: E501
            _match_test_for,
        )

        source = (
            "function test_F042_a() public {}\n"
            "function test_F042_b() public {}\n"
        )
        cand = ExploitCandidate(id="CAND-007", sourceId="F-042")
        assert _match_test_for(cand, source) == ""
        assert _match_test_for(
            ExploitCandidate(id="CAND-009", sourceId="F-099"), source) == ""
