"""#3674 — Gas is a first-class, separately-awarded tier.

Code4rena and CodeHawks grade High / Medium / QA / **Gas**, and the gas pot is
awarded on its own submission — $1,500 of the prize on the engagement this was
found on. audit-core could mint a `G-01` id and had nowhere to put the result,
so the gas report was hand-built outside the pipeline.
"""

from __future__ import annotations

import json

from audit_core.models import Report
from audit_core.phases.p8_reporting.automated_report_prep import (
    _SEVERITY_ORDER,
    gas_optimizations,
    partition_reportable,
)
from audit_core.render import render, render_html
from audit_core.severity_rubrics import SEVERITY_LADDER, is_gas_tier, ladder_rank

_GAS = {
    "id": "F-2", "title": "cache the array length", "finalSeverity": "Gas",
    "affectedCode": "src/A.sol:44", "recommendation": "hoist the length",
    "estimatedSaving": "~2,100 per iteration",
    "classification": "storage-read-in-loop",
}
_HIGH = {"id": "F-1", "title": "drain", "finalSeverity": "High"}


class TestOneCanonicalLadder:

    def test_the_two_ladders_are_the_same_ladder(self):
        # 8A's had `Gas` and no `Invalid`; `render._severity_table`'s had
        # `Invalid` and no `Gas`, and they disagreed about where `QA` sits.
        # `Invalid` is the one deliberate difference: a record with that label
        # is closed before id assignment, so there is no `Inv-01` bucket.
        assert set(_SEVERITY_ORDER) | {"Invalid"} == set(SEVERITY_LADDER)
        assert _SEVERITY_ORDER == [t for t in SEVERITY_LADDER if t != "Invalid"]

    def test_gas_no_longer_sorts_below_invalid(self):
        assert ladder_rank("Gas") < ladder_rank("Invalid")
        assert ladder_rank("Critical") < ladder_rank("High") < ladder_rank("QA")
        assert ladder_rank("nonsense") == len(SEVERITY_LADDER)

    def test_the_tier_predicate_is_case_tolerant(self):
        assert is_gas_tier("Gas") and is_gas_tier(" gas ")
        assert not is_gas_tier("Low") and not is_gas_tier("")


class TestTheGasDeliverable:

    def test_a_gas_record_leaves_the_findings_table(self):
        keep, excluded = partition_reportable([_HIGH, _GAS])
        assert [f["id"] for f in keep] == ["F-1"]
        # Routed, not closed — and still in the exclusion table, which is what
        # an operator reads to check every p7 record went somewhere.
        assert [(e.findingId, e.reason) for e in excluded] == [("F-2", "tier")]

    def test_it_lands_in_the_gas_section_as_an_instance_row(self):
        rows = gas_optimizations([_HIGH, _GAS])
        assert len(rows) == 1
        row = rows[0]
        assert (row.file, row.line) == ("src/A.sol", 44)
        assert row.estimatedSaving == "~2,100 per iteration"
        assert row.pattern == "storage-read-in-loop"
        assert row.suggestedChange == "hoist the length"

    def test_it_is_not_counted_in_the_severity_total(self):
        report = Report(
            findings=[],
            gasOptimizations=gas_optimizations([_GAS]),
        ).to_dict()
        report["findings"] = [{"id": "H-01", "severity": "High", "title": "x"}]
        md = render("report.json", report)
        assert "Gas Optimizations (1)" in md
        assert "cache the array length" in md or "hoist the length" in md
        total = md.split("**Total (canonical)**")[1].split("|")[1]
        assert total.strip() == "**1**", "the gas row is a separate deliverable"

    def test_it_renders_in_html_too_but_not_in_a_submission_body(self):
        report = {"meta": {}, "findings": [],
                  "gasOptimizations": [g.__dict__
                                       for g in gas_optimizations([_GAS])]}
        assert "Gas Optimizations (1)" in render_html("report.json", report)
        assert "Gas Optimizations" not in render_html(
            "report.json", report, view="submission")

    def test_the_standalone_artefact_is_written(self, tmp_path):
        from audit_core.phases.p8_reporting.manual_report_writing import (
            write_gas_deliverable,
        )

        report = {"meta": {"protocol": "Covalent"}, "findings": [],
                  "gasOptimizations": [g.__dict__
                                       for g in gas_optimizations([_GAS])]}
        payload = write_gas_deliverable(tmp_path, report)
        assert payload is not None
        written = json.loads((tmp_path / "gas-optimizations.json").read_text())
        assert len(written["gasOptimizations"]) == 1
        body = (tmp_path / "gas-optimizations.md").read_text()
        assert "# Gas Optimizations" in body
        assert "Covalent" in body

    def test_no_gas_rows_writes_nothing(self):
        # An empty gas submission is not a deliverable.
        assert write_nothing() is None


def write_nothing():
    from audit_core.phases.p8_reporting.manual_report_writing import (
        write_gas_deliverable,
    )

    return write_gas_deliverable(None, {"gasOptimizations": []})
