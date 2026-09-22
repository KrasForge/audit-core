"""Tests for the Phase 8C report-writeup prepare/apply handshake (posture B)."""

from __future__ import annotations

import json

from audit_core.phases.p8_reporting.report_proposals import (
    apply_report_writeups,
    prepare_report_writeup_tasks,
)

_PREP = {"meta": {"platform": "code4rena"}, "preFilled": [
    {"assignedId": "H-01", "severity": "High", "rootCause": "missing check",
     "recommendation": ""}]}


def test_prepare_builds_finding_and_summary_tasks():
    res = prepare_report_writeup_tasks(_PREP)
    assert res["taskCount"] == 2
    kinds = [t["kind"] for t in res["tasks"]]
    assert "finding" in kinds and "summary" in kinds
    finding = next(t for t in res["tasks"] if t["kind"] == "finding")
    assert finding["id"] == "H-01"
    assert "recommendation" in finding["targetFields"]
    assert "description" in finding["targetFields"]


def test_prepare_empty_without_findings():
    assert prepare_report_writeup_tasks({})["taskCount"] == 0


def test_apply_fills_blank_prose_only():
    report = {"executiveSummary": "", "findings": [
        {"id": "H-01", "title": "x", "recommendation": "", "description": "",
         "impact": "human wrote impact"}]}
    res = apply_report_writeups(report, [
        {"id": "H-01", "recommendation": "add the check",
         "description": "narrative", "impact": "AGENT CLOBBER?"},
        {"id": "summary", "executiveSummary": "3 highs found"}])
    f = res["report"]["findings"][0]
    assert f["recommendation"] == "add the check"
    assert f["description"] == "narrative"
    assert f["impact"] == "human wrote impact"  # preserved
    assert res["report"]["executiveSummary"] == "3 highs found"


def test_apply_redacts_drafted_prose_containing_a_secret_shape():
    """Prose filled by this pass never leaves report.json unredacted. (redact.py asymmetry)

    ``apply_report_writeups`` writes ``report.json`` directly and used to skip
    redaction on the theory that a later ``report_write`` (or render-time
    redaction) would catch it. Neither is guaranteed: a sibling field of the
    same finding may already have been masked by an *earlier* `report_write`
    run, and `merge_report`'s "non-blank existing prose is the auditor's edit"
    rule means neither field is ever revisited by a later pass. That produced
    a real finding where a keccak digest was masked in one field and left in
    plaintext one field away in the same record -- worse than either
    consistent choice, since the value was not protected and the sentence a
    reader scans first (Impact) had its central evidence destroyed. Every
    newly-filled field must come out consistently redacted, independent of
    whether report_write ever runs again.
    """
    digest = "fd06f6af3cc4641c1bedeb42248e26ef7f5b01e5027bd42af5dbdda2023bc981"
    report = {"findings": [{
        "id": "M-01", "title": "x", "recommendation": "",
        "description": "", "attackScenario": "",
        # already masked by an earlier report_write pass, non-blank -> preserved
        "impact": "both keccak(abi.encode(StakeInfo)) == [REDACTED]",
    }]}
    res = apply_report_writeups(report, [
        {"id": "M-01",
         "description": f"Both give keccak(abi.encode(StakeInfo)) equal to "
                         f"0x{digest}, with stake 1e18.",
         "attackScenario": f"Both hash to 0x{digest}."},
    ])
    f = res["report"]["findings"][0]
    assert digest not in f["description"]
    assert "[REDACTED]" in f["description"]
    assert digest not in f["attackScenario"]
    assert "[REDACTED]" in f["attackScenario"]
    # The preserved field stays exactly as it was -- untouched, not re-masked.
    assert f["impact"] == "both keccak(abi.encode(StakeInfo)) == [REDACTED]"


def test_apply_skips_unknown_finding():
    res = apply_report_writeups({"findings": []},
                                [{"id": "Z-99", "title": "x"}])
    assert res["apply"]["appliedCount"] == 0
    assert res["apply"]["skipped"][0]["reason"] == "unknown report finding id"


def test_apply_writes_artifacts(tmp_path):
    report = {"findings": [{"id": "H-01", "recommendation": ""}]}
    apply_report_writeups(report, [{"id": "H-01", "recommendation": "fix it"}],
                          output_dir=tmp_path)
    assert (tmp_path / "report.json").is_file()
    applied = json.loads((tmp_path / "report-writeups-applied.json").read_text())
    assert applied["appliedCount"] == 1


def test_report_finding_has_description_field():
    # regression: description was dropped by polish_findings before #1664
    from audit_core.models import ReportFinding
    assert "description" in ReportFinding.__dataclass_fields__


def test_apply_does_not_mutate_caller_report():
    # #1788: apply must not mutate the caller's input dict (never-mutate-input
    # discipline). Fills land on the returned/persisted copy only.
    report = {"executiveSummary": "", "findings": [
        {"id": "H-01", "recommendation": ""}]}
    original_finding = report["findings"][0]
    res = apply_report_writeups(report, [
        {"id": "H-01", "recommendation": "add the check"},
        {"id": "summary", "executiveSummary": "written"}])
    # caller's dict and its finding dict are untouched
    assert report["executiveSummary"] == ""
    assert original_finding["recommendation"] == ""
    assert report["findings"][0] is original_finding
    # the returned copy carries the fills
    assert res["report"]["executiveSummary"] == "written"
    assert res["report"]["findings"][0]["recommendation"] == "add the check"
    assert res["report"]["findings"][0] is not original_finding


def test_prepare_apply_join_on_assigned_id():
    # #1788 verified-correct: prepare derives task ids from `assignedId`, which
    # polish_findings uses as ReportFinding.id, and apply matches on report id —
    # so a proposal keyed by the prepared task id lands on the right finding.
    prep = {"meta": {}, "preFilled": [
        {"assignedId": "H-01", "severity": "High", "recommendation": ""}]}
    tasks = prepare_report_writeup_tasks(prep)
    finding_task = next(t for t in tasks["tasks"] if t["kind"] == "finding")
    tid = finding_task["id"]
    assert tid == "H-01"
    report = {"findings": [{"id": tid, "recommendation": ""}]}
    res = apply_report_writeups(report, [{"id": tid, "recommendation": "fix"}])
    assert res["report"]["findings"][0]["recommendation"] == "fix"
    assert res["apply"]["appliedCount"] == 1


def test_apply_summary_skips_when_fully_written():
    # blank-only fill for the summary task: nothing overwritten when both
    # summary fields are already present (locks the "already written" skip).
    report = {"executiveSummary": "auditor wrote this",
              "systemOverview": "auditor overview", "findings": []}
    res = apply_report_writeups(report, [
        {"id": "summary", "executiveSummary": "CLOBBER?",
         "systemOverview": "CLOBBER?"}])
    assert res["report"]["executiveSummary"] == "auditor wrote this"
    assert res["report"]["systemOverview"] == "auditor overview"
    assert res["apply"]["appliedCount"] == 0
    # The reason names the fields and how to take the draft: it is the one skip
    # that means the phase's headline deliverable was dropped, and it used to
    # read as one row among forty-six. (#3453)
    assert res["apply"]["skipped"][0]["id"] == "summary"
    assert "already hand-authored" in res["apply"]["skipped"][0]["reason"]


def test_apply_finding_skips_when_no_blank_fields():
    # blank-only fill for a finding: a fully-written finding is left intact
    # (locks the "no blank fields to fill" skip).
    report = {"findings": [
        {"id": "H-01", "title": "t", "impact": "i", "description": "d",
         "attackScenario": "a", "recommendation": "r"}]}
    res = apply_report_writeups(report, [
        {"id": "H-01", "recommendation": "CLOBBER", "impact": "CLOBBER"}])
    f = res["report"]["findings"][0]
    assert f["recommendation"] == "r"
    assert f["impact"] == "i"
    assert res["apply"]["appliedCount"] == 0
    # The skip now names the fields it declined. Collapsing them into nothing
    # is how `description` came out un-authored on all 57 findings of a run
    # this tool reported as a clean apply. (#3623)
    assert res["apply"]["skipped"][0] == {
        "id": "H-01",
        "reason": ("every proposed field already carries authored prose "
                   "(impact, recommendation)"),
        "retainedFields": ["impact", "recommendation"],
    }
    assert res["apply"]["retainedCount"] == 1


# ── #2207 — hygiene must not depend on which tool wrote report.json last ─


def test_applied_prose_is_relativized_on_disk(tmp_path):
    """`report_write` scrubs report.json through `finalize_report_hygiene`
    before writing; `apply_report_writeups` wrote the same file directly, so
    agent prose quoting a scaffold path landed absolute in report.json and
    stayed absolute until the next full report-write — reintroducing the
    /home/<user>/… leak #1967 exists to prevent. Path relativization is not a
    trust question, so it now runs unconditionally. (#2207)"""
    import json as _json

    repo = tmp_path / "target"
    out = tmp_path / "target" / "audit-output" / "p8_reporting"
    out.mkdir(parents=True)
    (repo / "src").mkdir(parents=True, exist_ok=True)

    report = {"findings": [{"id": "H-01", "title": "x"}]}
    proposals = [{
        "id": "H-01",
        "description": f"see {repo}/src/Vault.sol:42 for the unguarded call",
    }]
    apply_report_writeups(report, proposals, output_dir=out, repo=repo)

    on_disk = _json.loads((out / "report.json").read_text())
    prose = on_disk["findings"][0]["description"]
    assert str(repo) not in prose, prose
    assert "src/Vault.sol:42" in prose


def test_prose_is_still_stored_verbatim_apart_from_paths(tmp_path):
    # The "trusted client, verbatim prose" posture is kept for the *secrets*
    # pass — only relativization is unconditional.
    import json as _json

    out = tmp_path / "p8_reporting"
    out.mkdir(parents=True)
    report = {"findings": [{"id": "H-01", "title": "x"}]}
    apply_report_writeups(
        report, [{"id": "H-01", "description": "plain prose, no paths"}],
        output_dir=out, repo=tmp_path,
    )
    on_disk = _json.loads((out / "report.json").read_text())
    assert on_disk["findings"][0]["description"] == "plain prose, no paths"


def test_no_roots_is_a_no_op(tmp_path):

    out = tmp_path / "p8_reporting"
    out.mkdir(parents=True)
    report = {"findings": [{"id": "H-01", "title": "x"}]}
    res = apply_report_writeups(report, [{"id": "H-01", "description": "rc"}])
    assert res["apply"]["appliedCount"] == 1


class TestTemplatedSummaryIsReplaceable:
    """#3453 — `report_write` auto-composes a summary and apply only filled
    blanks, so the agent-drafted executive summary could never land."""

    REPORT = {
        "executiveSummary": "Audit of X. Identified 46 finding(s): ...",
        "systemOverview": "vault. Trust boundaries: admin to protocol",
        "generatedSummaryFields": ["executiveSummary", "systemOverview"],
        "findings": [],
    }
    DRAFT = [{"id": "summary",
              "executiveSummary": "the agent's considered narrative",
              "systemOverview": "the agent's considered overview"}]

    def test_the_templated_value_is_replaced(self):
        res = apply_report_writeups(dict(self.REPORT), self.DRAFT)
        assert res["report"]["executiveSummary"] == "the agent's considered narrative"
        assert res["apply"]["appliedCount"] == 1

    def test_the_marker_is_cleared_once_replaced(self):
        # So a second apply does not overwrite the prose that just landed.
        res = apply_report_writeups(dict(self.REPORT), self.DRAFT)
        assert res["report"]["generatedSummaryFields"] == []
        again = apply_report_writeups(
            res["report"], [{"id": "summary", "executiveSummary": "CLOBBER"}])
        assert again["report"]["executiveSummary"] == "the agent's considered narrative"

    def test_human_prose_is_still_protected(self):
        human = {**self.REPORT, "generatedSummaryFields": []}
        res = apply_report_writeups(human, self.DRAFT)
        assert res["report"]["executiveSummary"].startswith("Audit of X")
        assert res["apply"]["appliedCount"] == 0

    def test_a_partially_hand_edited_summary_keeps_the_edited_half(self):
        mixed = {**self.REPORT, "generatedSummaryFields": ["systemOverview"]}
        res = apply_report_writeups(mixed, self.DRAFT)
        assert res["report"]["executiveSummary"].startswith("Audit of X")
        assert res["report"]["systemOverview"] == "the agent's considered overview"


def test_apply_rerenders_report_md_with_the_authored_prose(tmp_path):
    """`report.md` is re-rendered from the merged report. (#3700)

    `report.md` is written by `report_write` — the step BEFORE this one — and
    this pass wrote only `report.json`, so the deliverable a human reads kept
    the machine-seeded 8A prose while `report.json` carried the authored
    write-ups. On a real engagement all 120 write-ups landed in `report.json`
    and none of them reached `report.md`. `--markdown` did not cover it: on
    this subcommand that flag renders the apply RECEIPT.
    """
    from audit_core.render import render

    report = {
        "findings": [{
            "id": "H-01", "title": "Unguarded debt update", "severity": "High",
            "rootCause": "SEEDED root cause", "seededFields": ["rootCause"],
        }],
    }
    (tmp_path / "report.md").write_text(render("report.json", report) + "\n")
    assert "SEEDED root cause" in (tmp_path / "report.md").read_text()

    apply_report_writeups(
        report, [{"id": "H-01", "rootCause": "AUTHORED root cause"}],
        output_dir=tmp_path)

    md = (tmp_path / "report.md").read_text()
    assert "AUTHORED root cause" in md
    assert "SEEDED root cause" not in md
