"""#3466 — the pipeline's internal ids must not cross the submission boundary.

Measured on Kuiper (Code4rena 2021-09): `report.submission.html` carried 123
`F-NNN`, 16 `DYN-NNN` and 167 `Exploit_CAND_NNN` occurrences, and 46 of 47
per-finding reports referenced an `F-NNN` the reader could not open.
"""

from __future__ import annotations

import re

from audit_core.phases.p8_reporting.immunefi_reports import write_immunefi_reports
from audit_core.phases.p8_reporting.submission_ids import (
    UNKNOWN_FINDING,
    build_alias_map,
    describe_finding,
    drop_merge_ledger,
    poc_contract_name,
    poc_file_name,
    scan_internal_ids,
    scrub_submission,
    strip_internal_ids,
    strip_poc_header,
    submission_filename,
    submission_slug,
    unique_name,
)
from audit_core.render import render_html

FINDINGS = [
    {"id": "C-01", "findingId": "F-001", "title": "settleAuction reads an unfloored curve",
     "severity": "Critical"},
    {"id": "C-02", "findingId": "F-005", "title": "fee accrual floors ibRatio to zero",
     "severity": "Critical", "mergedFrom": ["DYN-001", "F-029"]},
]


class TestCrossReferencesResolve:
    """Point 2: the clause is load-bearing for duplicate assessment, so only the
    label goes. Deleting the sentence would lose the reasoning."""

    def test_a_known_id_becomes_a_description(self):
        aliases = build_alias_map(FINDINGS)
        out = strip_internal_ids(
            "what makes this distinct from F-001 rather than a variant", aliases)
        assert "F-001" not in out
        assert "settleAuction" in out
        assert "rather than a variant" in out

    def test_an_unknown_id_still_leaves_a_readable_sentence(self):
        out = strip_internal_ids("this is distinct from F-777.", {})
        assert out == f"this is distinct from {UNKNOWN_FINDING}."

    def test_a_merged_source_id_resolves_to_the_surviving_finding(self):
        aliases = build_alias_map(FINDINGS)
        assert "ibRatio" in strip_internal_ids("corroborated by DYN-001", aliases)

    def test_the_description_comes_from_the_title(self):
        assert describe_finding(
            {"title": "an empty pending index makes the check vacuous"}
        ) == "the empty-pending-index-check finding"

    def test_a_titleless_finding_still_describes(self):
        assert describe_finding({}) == UNKNOWN_FINDING
        assert describe_finding(None) == UNKNOWN_FINDING


class TestTheTierLabelIsHandledSeparately:
    """The note at the end of the issue: `C-01` indexes a findings table, which
    a consolidated report has and a standalone submission does not."""

    def test_a_consolidated_render_keeps_the_tier_label(self):
        assert "C-01" in strip_internal_ids("see C-01 above", {})

    def test_a_standalone_submission_drops_it(self):
        out = strip_internal_ids("see C-01 above", build_alias_map(FINDINGS),
                                 tier_ids=True)
        assert "C-01" not in out and "settleAuction" in out

    def test_an_l2_reference_is_not_a_tier_label(self):
        # Two digits minimum, so `L-2` and hyphenated words survive.
        assert strip_internal_ids("deployed to L-2", {}, tier_ids=True) == \
            "deployed to L-2"


class TestThePoCStopsCarryingCandidateNumbers:
    """Point 4/5: the attached test is the artefact a judge runs."""

    def test_the_exported_contract_is_named_after_the_bug(self):
        assert poc_contract_name(FINDINGS[0]) == "PoC_SettleAuctionReadsUnflooredCurve"
        assert poc_file_name(FINDINGS[0]).endswith(".t.sol")

    def test_the_match_contract_instruction_names_the_export(self):
        out = strip_internal_ids(
            "Re-run `forge test --match-contract Exploit_CAND_002` after the fix.",
            {}, poc_name="PoC_EmptyIndexDrain")
        assert "Exploit_CAND_002" not in out
        assert "--match-contract PoC_EmptyIndexDrain" in out

    def test_the_generated_solidity_header_is_dropped(self):
        source = (
            "// SPDX-License-Identifier: MIT\n"
            "// PoC for CAND-002 (F-005): validateWeights has no length floor\n"
            "pragma solidity ^0.8.0;\n")
        out = strip_poc_header(source)
        assert "CAND-002" not in out
        assert "SPDX" in out and "pragma" in out

    def test_a_consolidated_view_renames_each_poc_to_its_own_finding(self):
        # One document, many findings, so a single `poc_name` cannot be right
        # for all of them; the alias map carries a per-finding export name.
        findings = [
            {"id": "C-01", "title": "settleAuction reads an unfloored curve",
             "poc": "Run `forge test --match-contract Exploit_CAND_002`."},
            {"id": "C-02", "title": "fee accrual floors ibRatio to zero",
             "poc": "Run `forge test --match-contract Exploit_CAND_007`."},
        ]
        aliases = build_alias_map(findings)
        out = strip_internal_ids(
            "contract Exploit_CAND_007 is PocHarness", aliases)
        assert out == "contract PoC_FeeAccrualFloorsIbRatio is PocHarness"

    def test_an_unresolved_poc_reference_is_still_a_valid_identifier(self):
        # It lands inside fenced Solidity and after --match-contract, where a
        # noun phrase does not compile.
        out = strip_internal_ids("contract Exploit_CAND_999 is PocHarness", {})
        assert out == "contract PoC_Attached is PocHarness"

    def test_the_inner_id_is_not_mangled_out_of_the_contract_name(self):
        # `Exploit_CAND_002` contains `CAND_002`; resolving the inner id first
        # would leave a half-rewritten identifier.
        out = strip_internal_ids("contract Exploit_CAND_002 is PocHarness", {},
                                 poc_name="PoC_X")
        assert out == "contract PoC_X is PocHarness"


class TestTheMergeLedgerIsNotRendered:
    """Point 3: an internal dedup ledger is not a submission section."""

    def test_the_sentence_goes_whole(self):
        # The payload is a list of PoC FILE paths, so it is full of dots that do
        # not end a sentence. Reading `.sol,` as a terminator used to leave
        # "The bug is real.sol, F-029 in b.t.sol, ..." behind.
        text = ("The bug is real. Corroborating PoCs for the findings merged "
                "into this one: F-004 in test-forge/Exploit_CAND_025.sol, "
                "F-029 in b.t.sol, DYN-001 in c.sol. Fix it.")
        assert drop_merge_ledger(text) == "The bug is real. Fix it."

    def test_an_inlined_poc_keeps_its_indentation(self):
        """#3780: the ledger's whitespace tidy-up flattened fenced Solidity.

        The collapse exists to repair the double space the removed sentence
        leaves behind in PROSE. Run over the assembled document it also hit
        every fenced body, and each line of an inlined exploit arrived in the
        submission indented by exactly one space -- the artefact a triager
        reads to decide the bug is real.
        """
        poc = ("```solidity\n"
               "    function test_drain() public {\n"
               "        // F-042: the armed entry never expires.\n"
               "        vm.warp(block.timestamp + 3650 days);\n"
               "    }\n"
               "```")
        text = ("The bug is real.  Corroborating PoCs for the findings merged "
                "into this one: F-004 in a.t.sol.\n\n" + poc)
        out = drop_merge_ledger(text)
        assert out.endswith(poc), "the fenced PoC must survive byte-identical"
        # ... while the prose half still gets both the removal and the tidy-up.
        assert out.startswith("The bug is real. \n\n")

    def test_a_poc_comment_survives_the_scrub_as_valid_solidity(self):
        """#3780: `// F-042: text` must stay a comment through the whole scrub.

        The reported corruption (`/: text`, which does not compile) came from
        outside audit-core, but the golden belongs here: the scrub crosses the
        one boundary where an inlined PoC becomes a document a triager copies
        and runs, and a comment marker it damaged would be invisible until then.
        """
        poc = ("```solidity\n"
               "        // F-042: the armed entry never expires.\n"
               "        assertEq(armed, 1, \"F-042 invariant broken\");\n"
               "```")
        out = scrub_submission(poc, {"f-042": "the never-expiring-arm finding"},
                               tier_ids=True)
        lines = out.splitlines()
        assert lines[1] == ("        // the never-expiring-arm finding: "
                            "the armed entry never expires.")
        # The assertion beside the message is evidence and is bit-identical;
        # only the human-readable half was ever in scope.
        assert lines[2] == ("        assertEq(armed, 1, "
                            "\"the never-expiring-arm finding invariant "
                            "broken\");")

    def test_scrub_runs_both_passes(self):
        out = scrub_submission(
            "Corroborating PoCs for the findings merged into this one: F-001.",
            build_alias_map(FINDINGS))
        assert out.strip() == ""


class TestTheGate:
    """Point 6: without it this regresses, because the ids are correct
    everywhere else in the pipeline."""

    def test_a_clean_document_reports_nothing(self):
        assert scan_internal_ids("no internal ids here", tier_ids=True) == []

    def test_every_pattern_the_issue_measured_is_caught(self):
        text = "F-001 CAND-002 DYN-006 C-01 Exploit_CAND_002"
        assert scan_internal_ids(text, tier_ids=True) == [
            "C-01", "CAND-002", "DYN-006", "Exploit_CAND_002", "F-001"]

    def test_the_tier_label_is_opt_in(self):
        assert "C-01" not in scan_internal_ids("C-01 and F-001")


class TestFilenames:
    def test_the_slug_carries_no_tier_prefix(self):
        assert submission_slug("An empty pending index makes it vacuous") == \
            "an-empty-pending-index-makes-it-vacuous"

    def test_two_findings_sharing_a_title_get_distinct_names(self):
        taken: set[str] = set()
        assert unique_name("dup", taken) == "dup.md"
        assert unique_name("dup", taken) == "dup-2.md"


class TestWrittenReportsAreClean:
    """End to end over the real writer."""

    BASE = {
        "severity": "Critical", "impact": "Funds are lost.",
        "attackScenario": "Attacker calls settleAuction().",
        "recommendation": "Floor the curve.",
        "poc": "Reproduced. Run `forge test --match-contract Exploit_CAND_002`.",
    }

    def _report(self):
        return {"meta": {}, "findings": [
            {**self.BASE, "id": "C-01", "findingId": "F-001",
             "title": "settleAuction reads an unfloored curve",
             "description": ("This is distinct from F-002 rather than a variant "
                             "of it.\nline two\nline three")},
            {**self.BASE, "id": "C-02", "findingId": "F-002",
             "title": "fee accrual floors ibRatio to zero",
             "description": "line one\nline two\nline three"},
        ]}

    def test_no_report_carries_an_internal_id(self, tmp_path):
        res = write_immunefi_reports(self._report(), tmp_path)
        assert res["written"] == 2
        assert res["internalIdLeaks"] == []
        assert res["degraded"] is False
        for name in res["files"]:
            body = (tmp_path / name).read_text()
            assert scan_internal_ids(body, tier_ids=True) == [], name

    def test_the_cross_reference_keeps_its_argument(self, tmp_path):
        res = write_immunefi_reports(self._report(), tmp_path)
        body = (tmp_path / res["files"][0]).read_text()
        assert "rather than a variant of it" in body
        assert "ibRatio" in body      # F-002 resolved to its description

    def test_the_filename_carries_the_tier_id_but_the_body_does_not(
        self, tmp_path,
    ):
        # #3466 removed the tier id from the filename AND the body. Only the
        # body needed it gone: a judge reads a submission in isolation with no
        # findings table, so `C-01` there is a dangling reference. A filename
        # never reaches that judge -- a submission is filed by pasting the body
        # -- and on the operator's disk the id is what makes the queue workable.
        # (#3494)
        res = write_immunefi_reports(self._report(), tmp_path)
        assert "immunefi/C-01-settleauction-reads-an-unfloored-curve.md" in (
            res["files"])
        # The body is still scrubbed — that half of #3466 is untouched, and the
        # class-level test above re-asserts it over every written file.
        body = (tmp_path / res["files"][0]).read_text()
        assert scan_internal_ids(body, tier_ids=True) == []


class TestTheSubmissionViewIsScrubbed:
    def test_the_html_submission_body_drops_internal_ids(self):
        report = {"meta": {"protocol": "Kuiper"}, "findings": [
            {"id": "C-01", "severity": "Critical",
             "title": "settleAuction reads an unfloored curve",
             "description": "distinct from F-002, not a variant",
             "impact": "loss", "recommendation": "floor it",
             "mergedFrom": ["DYN-001"]},
            {"id": "C-02", "severity": "Critical",
             "title": "fee accrual floors ibRatio to zero",
             "findingId": "F-002", "impact": "loss", "recommendation": "cap it"},
        ]}
        html = render_html("report.json", report, view="submission")
        assert scan_internal_ids(html) == []
        assert "ibRatio" in html

    def test_the_full_view_keeps_every_id(self):
        report = {"meta": {}, "findings": [
            {"id": "C-01", "severity": "Critical", "title": "t",
             "description": "see F-002", "mergedFrom": ["DYN-001"]}]}
        html = render_html("report.json", report, view="full")
        assert "F-002" in html
        assert "DYN-001" in html


class TestSubmissionFilenamesAreOperatorUsable:
    """#3494 — the reports sorted alphabetically by title and could not be
    mapped back to `report.md` without opening the index."""

    def test_the_slug_is_cut_on_a_word_boundary(self):
        # Byte-count truncation produced names ending mid-word --
        # `…and-1-wei-of-donat`, `…getrate-and-five-quo` -- which read as
        # corrupted rather than abbreviated.
        long = ("1 wei of donated tYS bricks depositAndFix and 1 wei of "
                "donated something else entirely")
        slug = submission_slug(long)
        assert len(slug) <= 60
        assert not slug.endswith("-")
        # Every segment is a whole word from the title.
        words = re.findall(r"[a-z0-9]+", long.lower())
        assert all(part in words for part in slug.split("-"))

    def test_a_short_title_is_untouched(self):
        assert submission_slug("Vault can be drained") == "vault-can-be-drained"

    def test_a_single_overlong_word_still_yields_a_slug(self):
        # The hard cut is better than an empty slug.
        slug = submission_slug("a" * 200)
        assert slug and len(slug) <= 60

    def test_an_empty_title_degrades(self):
        assert submission_slug("") == "finding"
        assert submission_slug("!!!") == "finding"

    def test_the_tier_id_prefixes_the_name(self):
        taken: set[str] = set()
        assert submission_filename(
            "H-01", "Anyone can sweep the LP balance", taken,
        ) == "H-01-anyone-can-sweep-the-lp-balance.md"

    def test_severity_globs_and_sorts(self):
        taken: set[str] = set()
        names = [
            submission_filename("M-03", "aave adapter mismeasures", taken),
            submission_filename("H-01", "sweep the LP balance", taken),
            submission_filename("H-02", "stranded shares", taken),
            submission_filename("I-11", "userdata arity mismatch", taken),
        ]
        # A directory listing now opens on the Highs, and `H-*.md` selects them.
        assert sorted(names)[0].startswith("H-01")
        assert len([n for n in names if n.startswith("H-")]) == 2

    def test_an_internal_id_never_reaches_the_filename(self):
        # `F-001` / `CAND-002` are the ids #3466 exists to keep out of a
        # submission. Only the tier vocabulary is allowed to prefix a name.
        taken: set[str] = set()
        for bad in ("F-001", "CAND-002", "DYN-006", "", "nonsense"):
            name = submission_filename(bad, "some title", taken)
            assert name.startswith("some-title"), name

    def test_two_findings_sharing_a_title_prefix_do_not_collide(self):
        # A 60-char slug can collide; a tier id cannot.
        taken: set[str] = set()
        long_a = "The controller strands a residue when exiting the pool early"
        long_b = "The controller strands a residue when exiting the pool late"
        a = submission_filename("H-01", long_a, taken)
        b = submission_filename("H-02", long_b, taken)
        assert a != b and not b.endswith("-2.md")


class TestAMissingAliasMapIsNotAnAbsentId:
    """#3670 — `gen_per_finding_reports` omitted `aliases=` and shipped 78
    occurrences of the sentinel to a client, three inside inlined PoC source.
    The sentinel is plausible English, so nothing looked broken."""

    def test_no_map_supplied_leaves_the_id_verbatim(self):
        # `None` is "nobody built a map"; `{}` is "built, and this id is
        # genuinely absent". Only the second is what the sentinel describes.
        assert strip_internal_ids("distinct from F-777.") == \
            "distinct from F-777."
        assert strip_internal_ids("distinct from F-777.", {}) == \
            f"distinct from {UNKNOWN_FINDING}."

    def test_the_leak_scanner_then_reports_the_omission(self):
        # The failure mode becomes loud instead of silent: forgetting the
        # kwarg now trips the gate that already exists.
        assert scan_internal_ids(strip_internal_ids("see F-777")) == ["F-777"]

    def test_an_unresolvable_id_inside_a_fence_stays_verbatim(self):
        # A noun phrase does not survive being read as code, and the PoC is
        # the artefact a judge diffs against the on-disk test.
        text = (
            "Cross-check F-777 below.\n\n"
            "```solidity\n"
            "/// @notice F-777 end-to-end DRAIN proof of concept.\n"
            "contract X {}\n"
            "```\n"
        )
        out = strip_internal_ids(text, {})
        assert f"Cross-check {UNKNOWN_FINDING} below." in out
        assert "/// @notice F-777 end-to-end DRAIN proof of concept." in out

    def test_a_resolvable_id_inside_a_fence_is_still_resolved(self):
        # Not a mute button: resolving is an EDIT to report prose, which
        # CLAUDE.md allows for a PoC's human-readable strings.
        text = "```solidity\n/// @notice F-001 proof.\n```\n"
        out = strip_internal_ids(text, build_alias_map(FINDINGS))
        assert "F-001" not in out
        assert "unfloored-curve" in out

    def test_the_per_finding_script_passes_a_map(self, tmp_path):
        import json
        import runpy
        import sys

        p8 = tmp_path / "audit-output" / "p8_reporting"
        p8.mkdir(parents=True)
        (p8 / "report.json").write_text(json.dumps({"meta": {}, "findings": [
            {"id": "H-01", "severity": "high",
             "title": "redeemRewards pays the reward pool out",
             "description": "The same root cause as F-007.",
             "poc": "```solidity\n/// @notice F-007 DRAIN proof.\n```"},
            {"id": "M-01", "severity": "medium", "findingId": "F-007",
             "title": "stake credits shares it never mints"},
        ]}))
        argv = sys.argv
        sys.argv = ["gen_per_finding_reports.py", str(tmp_path)]
        try:
            runpy.run_path("scripts/gen_per_finding_reports.py",
                           run_name="__main__")
        except SystemExit as exc:
            assert exc.code == 0
        finally:
            sys.argv = argv
        emitted = list((p8 / "findings").glob("*.md"))
        assert emitted
        for path in emitted:
            body = path.read_text()
            assert UNKNOWN_FINDING not in body, path.name
