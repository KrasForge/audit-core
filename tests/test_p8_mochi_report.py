"""Phase 8 regressions from the Web3Bugs `042_mochi-contest` run.

Nine defects, one shape: the reporting phase answered confidently about a
document it was not looking at.

- #3613 — no status filter, so 70 records p7 CLOSED and the whole QA tier got
  real report ids: 131 numbered findings where the report has 57.
- #3614 — #3532's scaffold guard exists in 8A and is missing in 8C, so
  `Exploit_CAND` appeared 57 times in the traceability table of a report whose
  finding bodies correctly carried no PoC.
- #3615 — `informationals` is rebuilt wholesale, so a re-run deleted the
  auditor's held-back-candidate entries.
- #3616 — the platform-compliance pass ran BEFORE `merge_report`, so all 13
  Highs were flagged "Missing required inline PoC" while each carried one.
- #3617 — the tools appendix read the ledger's own in-flight entry.
- #3618 — `claim_polarity` read an impact sentence as a safety claim.
- #3619 — `immunefi_reports` silently shipped an unread PoC reference.
- #3620 — every prepare/apply pair counted its own input and none read the task
  file it was answering.
- #3621 — semgrep check ids and a flattened home dir reached the deliverable.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.handshake import reconciliation_note, task_count, unanswered
from audit_core.phases.p8_reporting.automated_report_prep import (
    ExcludedRecord,
    assign_finding_ids,
    is_scaffold_poc,
    partition_reportable,
)
from audit_core.phases.p8_reporting.manual_report_writing import (
    apply_platform_compliance,
    apply_platform_format,
    build_traceability,
    merge_report,
    tools_from_ledger,
)
from audit_core.phases.p8_reporting.semi_automated_report_validation import (
    check_traceability_pocs,
)

# ── #3613 — the status filter ────────────────────────────────────────────


class TestClosedRecordsDoNotGetReportIds:
    """131 records became 131 numbered findings where 57 were real."""

    RECORDS = [
        {"id": "CAND-001", "title": "real high", "finalSeverity": "High"},
        {"id": "CAND-002", "title": "real medium", "finalSeverity": "Medium"},
        {"id": "CAND-003", "title": "dupe", "recordKind": "duplicate",
         "duplicateOf": "CAND-001"},
        {"id": "CAND-004", "title": "closed", "finalSeverity": "Not-A-Finding"},
        {"id": "CAND-005", "title": "held", "recordKind": "property-held"},
        {"id": "CAND-006", "title": "test/Exploit_CAND_006.t.sol",
         "recordKind": "scaffold-artifact"},
        {"id": "CAND-007", "title": "ungraded", "recordKind": "lead"},
        {"id": "CAND-008", "title": "sherlock-invalid", "finalSeverity": "invalid"},
    ]

    def test_only_the_two_real_findings_survive(self):
        keep, excluded = partition_reportable(self.RECORDS)
        assert [f["id"] for f in keep] == ["CAND-001", "CAND-002"]
        assert len(excluded) == 6

    def test_each_exclusion_names_the_label_that_closed_it(self):
        _, excluded = partition_reportable(self.RECORDS)
        by_id = {e.findingId: e for e in excluded}
        assert by_id["CAND-003"].reason == "recordKind"
        assert by_id["CAND-003"].label == "duplicate"
        # A verdict that arrived as the severity label, not as recordKind — the
        # shape the reported run actually had.
        assert by_id["CAND-004"].reason == "verdict"
        assert by_id["CAND-004"].label == "Not-A-Finding"
        assert by_id["CAND-007"].label == "lead"

    def test_the_closures_never_reach_assign_finding_ids(self):
        keep, _ = partition_reportable(self.RECORDS)
        ids = assign_finding_ids(keep)
        assert [m.assignedId for m in ids] == ["H-01", "M-01"]
        # The whole point: no `I-NN` for the six closures.
        assert not [m for m in ids if m.assignedId.startswith("I-")]

    def test_unfiltered_input_still_inflates_so_the_filter_is_load_bearing(self):
        ids = assign_finding_ids(self.RECORDS)
        informational = [m for m in ids if m.assignedId.startswith("I-")]
        assert len(informational) == 6

    def test_a_record_with_no_recordkind_is_kept(self):
        """Default to reporting. Over-reporting one row is recoverable."""
        keep, excluded = partition_reportable([{"id": "X", "severity": "low"}])
        assert len(keep) == 1 and excluded == []

    def test_malformed_rows_do_not_crash(self):
        keep, excluded = partition_reportable(["nope", None, 7])  # type: ignore[list-item]
        assert keep == [] and excluded == []


class TestQaIsATierNotAnUnknownLabel:
    """C4/CodeHawks grade High / Medium / QA, and `_PLATFORM_LABEL_MAP` writes
    `qa` itself — so a missing bucket relabelled the whole tier `Informational`."""

    def test_qa_gets_its_own_prefix(self):
        ids = assign_finding_ids([
            {"id": "A", "title": "a", "finalSeverity": "QA"},
            {"id": "B", "title": "b", "finalSeverity": "qa"},
        ])
        assert sorted(m.assignedId for m in ids) == ["Q-01", "Q-02"]
        assert {m.severity for m in ids} == {"QA"}

    def test_gas_gets_its_own_prefix(self):
        ids = assign_finding_ids([{"id": "A", "title": "a", "finalSeverity": "gas"}])
        assert ids[0].assignedId == "G-01"

    def test_informational_still_numbers_as_before(self):
        ids = assign_finding_ids([
            {"id": "A", "title": "a", "finalSeverity": "Informational"},
        ])
        assert ids[0].assignedId == "I-01"

    def test_an_unrecognised_label_is_logged_not_silently_absorbed(self, capsys):
        assign_finding_ids([{"id": "A", "title": "a", "finalSeverity": "spicy"}])
        err = capsys.readouterr().err
        assert "spicy x1" in err
        assert "no bucket" in err


# ── #3614 — the scaffold guard's missing second call site ────────────────


class TestScaffoldPocsDoNotReachTraceability:
    VALIDATED = {"findings": [
        {"id": "CAND-001", "title": "scaffolded", "poc": {
            "file": "test/audit-core-poc/Exploit_CAND_001.t.sol.scaffold",
            "command": "", "verified": False, "scaffold": True}},
        {"id": "CAND-002", "title": "real", "poc": {
            "file": "test/audit-core-poc/Exploit_CAND_002.t.sol",
            "command": "forge test --match-contract Exploit_CAND_002",
            "verified": True, "scaffold": False}},
    ]}

    def _findings(self):
        from audit_core.models import ReportFinding
        return [
            ReportFinding(id="H-01", title="scaffolded", findingId="CAND-001"),
            ReportFinding(id="H-02", title="real", findingId="CAND-002"),
        ]

    def test_the_scaffold_path_is_suppressed(self):
        links = build_traceability(self._findings(), {}, {}, self.VALIDATED)
        assert links[0].pocFile == ""
        assert ".scaffold" not in links[0].pocFile

    def test_the_suppression_says_so_rather_than_leaving_a_blank_cell(self):
        links = build_traceability(self._findings(), {}, {}, self.VALIDATED)
        assert links[0].pocStatus == "none (unimplemented scaffold)"
        assert links[1].pocStatus == "present"

    def test_a_completed_poc_keeps_the_exploit_cand_name(self):
        """#3608 makes the WRITTEN PoC the scaffold path minus `.scaffold`, so
        matching the `Exploit_CAND_*` basename — as #3614 proposed — would
        suppress every real PoC the pipeline produces."""
        links = build_traceability(self._findings(), {}, {}, self.VALIDATED)
        assert links[1].pocFile.endswith("Exploit_CAND_002.t.sol")
        assert not is_scaffold_poc("test/Exploit_CAND_002.t.sol")
        assert is_scaffold_poc("test/Exploit_CAND_002.t.sol.scaffold")

    def test_the_ship_gate_errors_on_a_scaffold_in_traceability(self, tmp_path):
        from audit_core.validate import _check_scaffold_poc_paths

        p8 = tmp_path / "p8_reporting"
        p8.mkdir(parents=True)
        (p8 / "report.json").write_text(json.dumps({"traceability": [
            {"findingId": "H-01", "pocFile": "test/Exploit_CAND_001.t.sol.scaffold"},
            {"findingId": "H-02", "pocFile": "test/Exploit_CAND_002.t.sol"},
        ]}))
        issues = _check_scaffold_poc_paths(tmp_path)
        assert len(issues) == 1
        assert issues[0].severity == "error"
        assert "H-01" in issues[0].message

    def test_report_validation_flags_it_too(self):
        warnings = check_traceability_pocs({"traceability": [
            {"findingId": "H-01", "pocFile": "a/Exploit_CAND_001.t.sol.scaffold"},
            {"findingId": "H-02", "pocFile": "a/Exploit_CAND_002.t.sol"},
        ]})
        assert [w.assignedId for w in warnings] == ["H-01"]
        assert warnings[0].mistake == "scaffold-poc-in-traceability"

    def test_no_traceability_is_not_an_error(self, tmp_path):
        from audit_core.validate import _check_scaffold_poc_paths

        assert _check_scaffold_poc_paths(tmp_path) == []
        assert check_traceability_pocs(None) == []


# ── #3616 — compliance judged the wrong document ─────────────────────────


class TestComplianceRunsOnTheMergedReport:
    SCOPE = {"platform": "code4rena"}

    def test_the_rebuild_no_longer_writes_compliance_notes(self):
        """The rebuild's `poc` is blank whenever p6 left scaffolds, which is
        exactly when the check fired — on 13 of 13 Highs that had one."""
        from audit_core.models import ReportFinding

        findings, fmt = apply_platform_format(
            [ReportFinding(id="H-01", severity="High", poc="")], self.SCOPE)
        assert fmt == "markdown-c4"
        assert findings[0].platformNotes == ""

    def test_the_merged_poc_clears_the_flag(self):
        rebuilt = {"findings": [{"findingId": "CAND-001", "id": "H-01",
                                 "severity": "High", "poc": ""}]}
        on_disk = {"findings": [{"findingId": "CAND-001", "id": "H-01",
                                 "severity": "High",
                                 "poc": "```solidity\nfunction test_exploit()"}]}
        merged = apply_platform_compliance(
            merge_report(on_disk, rebuilt), self.SCOPE)
        assert merged["findings"][0]["complianceNotes"] == []

    def test_a_genuinely_missing_poc_is_still_flagged(self):
        merged = apply_platform_compliance(
            {"findings": [{"id": "H-01", "severity": "High", "poc": ""}]},
            self.SCOPE)
        assert merged["findings"][0]["complianceNotes"] == [
            "[C4] Missing required inline PoC for High/Critical"]

    def test_the_notes_are_machine_owned_so_a_clear_survives(self):
        """`platformNotes` being a prose field made a deliberate clear
        indistinguishable from an empty default, so the stale note came back."""
        report = {"findings": [{"id": "H-01", "severity": "High", "poc": "x",
                                "platformNotes": ""}]}
        out = apply_platform_compliance(report, self.SCOPE)
        assert out["findings"][0]["platformNotes"] == ""
        assert out["findings"][0]["complianceNotes"] == []

    def test_a_previous_versions_note_is_migrated_out_of_the_prose_field(self):
        report = {"findings": [{
            "id": "H-01", "severity": "High", "poc": "x",
            "platformNotes": ("auditor's own note; "
                              "[C4] Missing required inline PoC for High/Critical"),
        }]}
        out = apply_platform_compliance(report, self.SCOPE)
        assert out["findings"][0]["platformNotes"] == "auditor's own note"
        assert out["findings"][0]["complianceNotes"] == []

    def test_it_is_idempotent(self):
        report = {"findings": [{"id": "H-01", "severity": "High", "poc": "",
                                "platformNotes": "keep me"}]}
        once = apply_platform_compliance(report, self.SCOPE)
        twice = apply_platform_compliance(once, self.SCOPE)
        assert twice["findings"][0]["platformNotes"] == "keep me"
        assert len(twice["findings"][0]["complianceNotes"]) == 1

    def test_a_non_dict_report_is_returned_unchanged(self):
        assert apply_platform_compliance(None, self.SCOPE) is None  # type: ignore[arg-type]


# ── #3615 — the informationals section survives a re-run ─────────────────


def test_a_rerun_does_not_delete_held_back_candidates():
    on_disk = {"informationals": [
        {"id": "I-01", "title": "held back by the auditor"}]}
    rebuilt = {"informationals": []}
    merged = merge_report(on_disk, rebuilt)
    assert merged["informationals"] == on_disk["informationals"]


def test_the_rebuilds_p6_discards_and_the_auditors_entries_are_unioned():
    on_disk = {"informationals": [{"id": "I-01", "title": "auditor's"}]}
    rebuilt = {"informationals": [{"id": "I-02", "title": "p6 discard"}]}
    titles = [e["title"] for e in merge_report(on_disk, rebuilt)["informationals"]]
    assert titles == ["auditor's", "p6 discard"]


# ── #3617 — the ledger's own in-flight entry ─────────────────────────────


def test_the_appendix_does_not_report_its_own_run(tmp_path):
    """On a re-run `report_write` read its OWN previous entry and told the
    reader the report was degraded."""
    (tmp_path / "phase-ledger.json").write_text(json.dumps({"runs": {
        "slither": {"status": "ran"},
        "mythril": {"status": "skipped", "reason": "binary absent"},
        "report_write": {"status": "degraded", "reason": "unmet upstream: p7"},
    }}))
    tools, notes = tools_from_ledger(tmp_path)
    assert "report_write" in tools
    assert not any("report_write" in n for n in notes)
    assert any("mythril" in n and "binary absent" in n for n in notes)


# ── #3620 — the handshake's missing denominator ──────────────────────────


class TestHandshakeReconciliation:
    def test_the_task_file_supplies_the_denominator(self, tmp_path):
        (tmp_path / "author-field-tasks.json").write_text(
            json.dumps({"taskCount": 131, "tasks": []}))
        assert task_count(tmp_path, "author-field-tasks.json") == 131

    def test_it_falls_back_to_counting_the_tasks(self, tmp_path):
        (tmp_path / "t.json").write_text(json.dumps({"tasks": [{}, {}, {}]}))
        assert task_count(tmp_path, "t.json") == 3

    def test_an_unreadable_task_file_degrades_to_zero(self, tmp_path):
        assert task_count(tmp_path, "missing.json") == 0
        assert task_count(None, "missing.json") == 0

    def test_the_note_states_the_gap(self):
        note = reconciliation_note(131, 12, noun="task", subject="finding")
        assert "12 of 131" in note
        assert "119 finding(s)" in note
        assert "UNANSWERED" in note

    def test_a_complete_handshake_carries_no_caveat(self):
        assert reconciliation_note(12, 12) == ""

    def test_no_denominator_says_nothing_rather_than_something_wrong(self):
        assert reconciliation_note(0, 12) == ""

    def test_over_answering_does_not_go_negative(self):
        assert unanswered(3, 9) == 0


# ── #3621 — what reaches the deliverable ─────────────────────────────────


def test_a_semgrep_check_id_loses_its_machine_local_rules_root():
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        normalize_check_id,
    )

    assert normalize_check_id(
        "home.ik.tools.semgrep-rules.solidity.reentrancy"
    ) == "solidity.reentrancy"
    assert normalize_check_id("solidity.security.reentrancy") == \
        "solidity.security.reentrancy"
    assert normalize_check_id(None) == ""


def test_a_flattened_home_directory_is_relativized():
    from audit_core.redact import relativize_paths

    out = relativize_paths({"id": "home.ik.audit-targets.mochi.rules"}, ["/nowhere"])
    assert out == {"id": "~.audit-targets.mochi.rules"}


# ── the excluded-record model itself ─────────────────────────────────────


@pytest.mark.parametrize("field_name", ["findingId", "title", "reason", "label"])
def test_excluded_record_defaults_to_empty(field_name):
    assert getattr(ExcludedRecord(), field_name) == ""


def test_report_prep_template_declares_excluded_records():
    template = Path("src/audit_core/json/p8_reporting/report-prep.json")
    assert "excludedRecords" in json.loads(template.read_text())


# ── #3619 — a bare filename is prose, not a missing PoC file ─────────────


class TestImmunefiPocReferences:
    def test_a_bare_contract_name_is_not_treated_as_a_path(self):
        """It put "the PoC file `FeePoolV0.sol` could not be read" into 15
        submissions while the exploit was inlined three paragraphs up."""
        from audit_core.phases.p8_reporting.immunefi_reports import (
            poc_file_references,
        )

        assert poc_file_references(
            "The attacker calls FeePoolV0.sol::claim() ...") == []

    def test_a_real_reference_carries_a_directory_component(self):
        from audit_core.phases.p8_reporting.immunefi_reports import (
            poc_file_references,
        )

        assert poc_file_references(
            "See test/audit-core-poc/Exploit_CAND_001.t.sol for the run."
        ) == ["test/audit-core-poc/Exploit_CAND_001.t.sol"]

    def test_an_unread_poc_is_reported_not_only_narrated(self, tmp_path):
        from audit_core.phases.p8_reporting import immunefi_reports as ir

        ir._POC_UNREAD.clear()
        out = ir._embed_poc(
            {"poc": "See test/p6/Missing.t.sol"}, tmp_path, roots=[tmp_path])
        assert "could not be read" in out
        assert ir._POC_UNREAD == ["test/p6/Missing.t.sol"]
        ir._POC_UNREAD.clear()

    def test_an_inlined_poc_is_embedded_and_records_no_gap(self, tmp_path):
        from audit_core.phases.p8_reporting import immunefi_reports as ir

        (tmp_path / "test").mkdir()
        (tmp_path / "test" / "Ok.t.sol").write_text(
            "contract Ok { function test_exploit() public {} }")
        ir._POC_UNREAD.clear()
        out = ir._embed_poc(
            {"poc": "See test/Ok.t.sol"}, tmp_path, roots=[tmp_path])
        assert "test_exploit" in out
        assert ir._POC_UNREAD == []


# ── #3618 — an impact sentence is not a safety claim ─────────────────────


class TestClaimPolarity:
    def test_an_impact_sentence_is_not_read_as_a_safety_claim(self):
        from audit_core.claim_polarity import asserts_safety

        assert not asserts_safety(
            "An attacker can drain the pool because the balance is never "
            "checked against the recorded total")

    def test_a_real_safety_claim_still_registers(self):
        from audit_core.claim_polarity import asserts_safety

        assert asserts_safety(
            "This path is unreachable: the guard reverts before any transfer")


# ── #3623 — the prose pass was attested, never measured ──────────────────


class TestSeededProseIsReachableByTheAuthoringHandshake:
    """`description` is always seeded from p4, and `apply_report_writeups`
    filled only BLANK fields — so it was filled 0 times across 57 findings
    while the tool reported `skipped: 0`, and it carried 105 of the report's
    200 em dashes."""

    def test_report_prep_marks_what_it_inherited(self):
        from audit_core.models import FindingIdMapping
        from audit_core.phases.p8_reporting.automated_report_prep import (
            prefill_finding_templates,
        )

        [pf] = prefill_finding_templates(
            [{"id": "CAND-001", "title": "t", "description": "inherited p4 prose"}],
            [FindingIdMapping(findingId="CAND-001", assignedId="H-01",
                              severity="High")],
        )
        assert "description" in pf.seededFields
        assert "title" in pf.seededFields
        # Nothing seeded it, so it is not claimed as inherited.
        assert "recommendation" not in pf.seededFields

    def test_the_authoring_pass_can_now_replace_it(self):
        from audit_core.phases.p8_reporting.report_proposals import (
            apply_report_writeups,
        )

        report = {"findings": [{
            "id": "H-01", "description": "inherited p4 prose",
            "seededFields": ["description"],
        }]}
        out = apply_report_writeups(
            report, {"H-01": {"description": "authored Phase 8 narrative"}})
        f = out["report"]["findings"][0]
        assert f["description"] == "authored Phase 8 narrative"
        assert f["seededFields"] == []
        assert out["apply"]["applied"][0]["filledFields"] == ["description"]

    def test_genuine_auditor_prose_is_still_never_overwritten(self):
        from audit_core.phases.p8_reporting.report_proposals import (
            apply_report_writeups,
        )

        report = {"findings": [{"id": "H-01", "description": "auditor wrote this"}]}
        out = apply_report_writeups(
            report, {"H-01": {"description": "a draft"}})
        assert out["report"]["findings"][0]["description"] == "auditor wrote this"

    def test_a_decline_is_recorded_rather_than_collapsing_into_nothing(self):
        from audit_core.phases.p8_reporting.report_proposals import (
            apply_report_writeups,
        )

        report = {"findings": [{
            "id": "H-01", "description": "auditor wrote this", "impact": "",
        }]}
        out = apply_report_writeups(report, {"H-01": {
            "description": "a draft", "impact": "authored impact"}})
        row = out["apply"]["applied"][0]
        assert row["filledFields"] == ["impact"]
        assert row["retainedFields"] == ["description"]
        assert out["apply"]["retainedCount"] == 1
        assert "NOT authored in Phase 8" in out["apply"]["notes"]

    def test_a_clean_apply_carries_no_retained_noise(self):
        from audit_core.phases.p8_reporting.report_proposals import (
            apply_report_writeups,
        )

        out = apply_report_writeups(
            {"findings": [{"id": "H-01"}]}, {"H-01": {"impact": "x"}})
        assert out["apply"]["retainedCount"] == 0
        assert "retainedFields" not in out["apply"]["applied"][0]


class TestProseCoverageIsMeasuredPerSection:
    """One section held 200 em dashes and every other held 0, in a report the
    lead reported as fully rewritten. Nothing in 8B looks at prose at all."""

    def _doc(self, findings_body: str) -> str:
        clean = "plain sentences that carry no dashes at all. " * 40
        return (
            f"## Executive Summary\n\n{clean}\n\n"
            f"## System Overview\n\n{clean}\n\n"
            f"## Findings\n\n{findings_body}\n"
        )

    def test_a_skipped_section_is_named(self):
        from audit_core.phases.p8_reporting.semi_automated_report_validation import (
            measure_section_style,
        )

        dashed = "the guard — which never fired — let the call through. " * 40
        rows = {s.section: s for s in measure_section_style(self._doc(dashed))}
        assert rows["Findings"].outlierNote
        assert "Findings" in rows
        assert rows["Executive Summary"].outlierNote == ""
        assert rows["Findings"].emDashes == 80

    def test_a_uniformly_dashed_document_is_a_style_choice_not_a_gap(self):
        from audit_core.phases.p8_reporting.semi_automated_report_validation import (
            measure_section_style,
        )

        dashed = "the guard — which never fired — let the call through. " * 40
        doc = f"## A\n\n{dashed}\n\n## B\n\n{dashed}\n\n## C\n\n{dashed}\n"
        assert all(not s.outlierNote for s in measure_section_style(doc))

    def test_a_short_section_is_not_judged_on_one_dash(self):
        from audit_core.phases.p8_reporting.semi_automated_report_validation import (
            measure_section_style,
        )

        clean = "plain sentences that carry no dashes at all. " * 40
        doc = f"## Long\n\n{clean}\n\n## Severity Summary\n\n13 High — 24 Medium\n"
        rows = {s.section: s for s in measure_section_style(doc)}
        assert rows["Severity Summary"].outlierNote == ""

    def test_an_absent_report_measures_nothing_rather_than_passing(self):
        from audit_core.phases.p8_reporting.semi_automated_report_validation import (
            measure_section_style,
        )

        assert measure_section_style("") == []
        assert measure_section_style(None) == []  # type: ignore[arg-type]

    def test_the_measurement_reaches_the_artefact(self, tmp_path):
        from audit_core.phases.p8_reporting.semi_automated_report_validation import (
            run_semi_automated_report_validation,
        )

        dashed = "the guard — which never fired — let the call through. " * 40
        (tmp_path / "report.md").write_text(self._doc(dashed))
        result = run_semi_automated_report_validation(
            tmp_path, {"preFilled": []}, {"findings": []}, {},
            output_dir=tmp_path,
        )
        outliers = [s for s in result.styleCoverage if s.outlierNote]
        assert [s.section for s in outliers] == ["Findings"]


def test_seeded_fields_shrink_across_a_rebuild_and_never_grow_back():
    """8A re-derives `seededFields` from p4 every run, so without this the
    authored description becomes machine-seeded again and overwritable. (#3623)"""
    on_disk = {"findings": [{"findingId": "CAND-001", "id": "H-01",
                             "description": "authored in Phase 8",
                             "seededFields": []}]}
    rebuilt = {"findings": [{"findingId": "CAND-001", "id": "H-01",
                             "description": "inherited p4 prose",
                             "seededFields": ["description", "title"]}]}
    merged = merge_report(on_disk, rebuilt)["findings"][0]
    assert merged["description"] == "authored in Phase 8"
    assert merged["seededFields"] == []


def test_a_finding_absent_from_disk_keeps_the_rebuilds_seeded_set():
    rebuilt = {"findings": [{"findingId": "CAND-002", "id": "H-02",
                             "seededFields": ["description"]}]}
    merged = merge_report({"findings": []}, rebuilt)["findings"][0]
    assert merged["seededFields"] == ["description"]
