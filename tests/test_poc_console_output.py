"""The PoC's terminal output reaches the report by default. (#3781, #3698)

`immunefi_reports._observed_result_section` has rendered a finding's
`observedResult` as the verbatim `forge test` block since #3698, and NO producer
anywhere wrote the field: `grep -rn observedResult src/` hit exactly one module,
the renderer. So the section never appeared in a generated report. On the
engagement that surfaced this, `observedResult` was empty on 97 of 97 findings
and the console blocks in the shipped reports had been pasted in by hand.

These tests pin the whole chain that closes it -- 6B.2b captures the output,
`promote_candidates` writes it onto the validated finding, 8A rejoins it onto
the report template, 8C carries it into `report.json`, and both per-finding
renderers emit it -- plus the half that matters more: a PoC that never RAN
still produces no section, because a fabricated pass is worse than a missing
one.
"""

from audit_core.models import FindingIdMapping
from audit_core.phases.p6_exploit_development.manual_exploit_development import (
    promote_candidates,
)
from audit_core.phases.p6_exploit_development.semi_automated_validation import (
    _CONSOLE_HEAD_LINES,
    _CONSOLE_MAX_CHARS,
    _CONSOLE_TAIL_LINES,
    capture_console_output,
)
from audit_core.phases.p8_reporting.automated_report_prep import (
    _observed_results,
    prefill_finding_templates,
)
from audit_core.phases.p8_reporting.immunefi_reports import immunefi_report
from audit_core.phases.p8_reporting.manual_report_writing import polish_findings
from audit_core.render import render, render_html

#: A realistic `forge test -vv` run: the header, the PoC's own `console.log`
#: block (indented, which is the part a whitespace collapse destroys), the
#: `[PASS]` line and the `Suite result:` line.
FORGE_OUTPUT = """\
[⠒] Compiling...
No files changed, compilation skipped

Ran 1 test for test/audit-core/PoC_Inflation.t.sol:PoCInflation
[PASS] test_attacker_drains_vault() (gas: 412093)
Logs:
  vault assets before: 1000000000000000000000
  attacker shares: 1
  vault assets after: 0

Suite result: ok. 1 passed; 0 failed; 0 skipped; finished in 3.21ms
"""

PREP = {"candidates": [{
    "id": "CAND-001",
    "title": "share-price inflation drains the vault",
    "sourcePhase": "4.1",
    "sourceId": "F-001",
    "suggestedClassification": "theft",
    "pocScaffoldPath": "test/audit-core/PoC_Inflation.t.sol",
}]}


def _validation(poc_run: dict | None) -> dict:
    return {
        "validatedCandidates": [
            {"candidateId": "CAND-001", "verdict": "prove-worthy"}],
        "pocRuns": [poc_run] if poc_run else [],
    }


def _report_finding(validated: dict) -> dict:
    """Drive the p6 artefact through 8A and 8C to one `report.json` finding."""
    triaged = [{"id": "CAND-001", "title": "t", "severity": "High",
                "sourceId": "F-001"}]
    mappings = [FindingIdMapping(
        findingId="CAND-001", assignedId="H-01", severity="High", title="t")]
    pre_filled = prefill_finding_templates(
        triaged, mappings, None, None, None, None,
        _observed_results(validated),
    )
    polished = polish_findings({"preFilled": [vars(p) for p in pre_filled]}, {})
    return vars(polished[0])


class TestCapture:
    """6B.2b runs forge and used to throw the output away."""

    def test_ansi_is_stripped_and_indentation_is_not(self):
        coloured = "Ran 1 test\n\x1b[32m[PASS]\x1b[0m t() (gas: 1)\n  label: 42"
        out = capture_console_output(coloured)
        assert "\x1b" not in out
        assert "[PASS] t() (gas: 1)" in out
        # `drop_merge_ledger` flattened fenced code by collapsing whitespace
        # document-wide, and a re-indented PoC is the artefact a triager reads
        # to decide the bug is real. Nothing here may touch interior
        # whitespace. (#3780)
        assert "\n  label: 42" in out

    def test_verbatim_output_survives_whole(self):
        assert capture_console_output(FORGE_OUTPUT) == FORGE_OUTPUT.rstrip("\n")

    def test_a_long_run_keeps_both_ends_and_says_what_it_dropped(self):
        lines = [f"line {i}" for i in range(1000)]
        out = capture_console_output("\n".join(lines))
        assert "line 0" in out and "line 999" in out
        elided = 1000 - _CONSOLE_HEAD_LINES - _CONSOLE_TAIL_LINES
        # Never a silent truncation: the marker states the count.
        assert f"... {elided} lines elided ..." in out
        assert f"line {_CONSOLE_HEAD_LINES + 10}" not in out

    def test_one_enormous_line_is_capped_too(self):
        out = capture_console_output("head\n" + "0xdeadbeef" * 100_000)
        assert len(out) < _CONSOLE_MAX_CHARS + 200
        assert "characters elided ..." in out

    def test_nothing_run_captures_nothing(self):
        assert capture_console_output("") == ""
        assert capture_console_output("\n\n") == ""


class TestPromotion:
    """p6: the passing run's output lands on the validated finding."""

    def test_a_passing_run_carries_its_console_output(self):
        findings, _ = promote_candidates(PREP, _validation({
            "candidateId": "CAND-001", "status": "passing",
            "path": "test/audit-core/PoC_Inflation.t.sol",
            "consoleOutput": capture_console_output(FORGE_OUTPUT),
        }))
        assert findings[0].poc.verified is True
        assert "Suite result: ok. 1 passed" in findings[0].poc.observedResult

    def test_a_failing_run_records_no_observed_result(self):
        """A FAIL log under "Observed Result" reads as evidence FOR the finding
        it refutes. Same rule `measuredDeltas` already follows."""
        findings, _ = promote_candidates(PREP, _validation({
            "candidateId": "CAND-001", "status": "failing",
            "consoleOutput": "[FAIL: assertion failed] test_x()",
        }))
        assert findings[0].poc.observedResult == ""

    def test_an_unrun_poc_records_no_observed_result(self):
        for status in ("not-implemented", "unknown"):
            findings, _ = promote_candidates(PREP, _validation({
                "candidateId": "CAND-001", "status": status, "consoleOutput": "",
            }))
            assert findings[0].poc.observedResult == "", status

    def test_no_poc_run_at_all_records_no_observed_result(self):
        findings, _ = promote_candidates(PREP, _validation(None))
        assert findings[0].poc.observedResult == ""


class TestReachesTheReport:
    """p8: the golden path, p6 artefact in, rendered report out."""

    VALIDATED = {"findings": [{
        "id": "CAND-001",
        "sourceId": "F-001",
        "poc": {"file": "test/audit-core/PoC_Inflation.t.sol",
                "command": "forge test --match-path test/audit-core/"
                           "PoC_Inflation.t.sol -vv",
                "verified": True,
                "observedResult": FORGE_OUTPUT.rstrip("\n")},
    }]}

    def test_the_rejoin_keys_on_id_and_sourceid(self):
        out = _observed_results(self.VALIDATED)
        assert "Suite result: ok. 1 passed" in out["CAND-001"]
        assert out["F-001"] == out["CAND-001"]

    def test_an_unrun_poc_contributes_no_key(self):
        assert _observed_results({"findings": [
            {"id": "CAND-002", "poc": {"file": "x.t.sol", "verified": False}},
            {"id": "CAND-003", "poc": {"observedResult": ""}},
            {"id": "CAND-004", "poc": "a plain string poc"},
        ]}) == {}

    def test_it_lands_on_the_report_finding(self):
        finding = _report_finding(self.VALIDATED)
        assert "vault assets before: 1000000000000000000000" in (
            finding["observedResult"])
        # Kept OUT of the flattened `poc` text: that field is the reproduce
        # instruction, and burying it under a hundred lines of output is how
        # the command stops being findable.
        assert "Suite result" not in finding["poc"]

    def test_the_per_finding_renderer_emits_it_verbatim_by_default(self):
        finding = _report_finding(self.VALIDATED)
        md = immunefi_report(finding)
        assert "## Observed Result" in md
        section = md[md.index("## Observed Result"):]
        assert "[PASS] test_attacker_drains_vault()" in section
        assert "Suite result: ok. 1 passed" in section
        # Fenced, and indented log lines still indented.
        assert "```" in section
        assert "\n  vault assets after: 0" in section
        # The evidence follows the exploit, never precedes it.
        assert md.index("## Proof of Concept") < md.index("## Observed Result")

    def test_report_md_carries_it_under_the_poc_block(self):
        finding = _report_finding(self.VALIDATED)
        finding["poc"] = "forge test --match-path test/audit-core/PoC.t.sol -vv"
        md = render("report.json", {"findings": [finding]})
        assert "**Observed Result:**" in md
        assert "Suite result: ok. 1 passed" in md
        assert md.index("**PoC:**") < md.index("**Observed Result:**")

    def test_report_html_does_not_disagree_with_report_md(self):
        """Both renderers walk the same `report.json`. A block in one and not
        the other is two documents disagreeing about the evidence."""
        finding = _report_finding(self.VALIDATED)
        html = render_html("report.json", {"findings": [finding]})
        assert "Observed Result" in html
        assert "Suite result: ok. 1 passed" in html

    def test_an_unrun_poc_leaves_the_section_absent_everywhere(self):
        """The whole point. No output is no section, in every renderer -- not
        an empty fence, and never an invented pass."""
        finding = _report_finding({"findings": [{
            "id": "CAND-001", "sourceId": "F-001",
            "poc": {"file": "test/audit-core/PoC_Inflation.t.sol",
                    "command": "forge test", "verified": False},
        }]})
        assert finding["observedResult"] == ""
        md = immunefi_report(finding)
        assert "## Observed Result" not in md
        report_md = render("report.json", {"findings": [finding]})
        assert "**Observed Result:**" not in report_md
