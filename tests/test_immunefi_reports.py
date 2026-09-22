"""Tests for the per-finding Immunefi bug reports (Phase 8D)."""

from __future__ import annotations

import json

import pytest

from audit_core.phases.p8_reporting.immunefi_reports import (
    immunefi_report,
    is_submittable,
    write_immunefi_reports,
)

GOOD = {
    "id": "H-01",
    "title": "Reentrancy in withdraw leads to total loss of funds",
    "severity": "High",
    "description": "A long description.\n\nWith a second paragraph of detail.\n\nAnd a third.",
    "rootCause": "The external call precedes the balance update.",
    "impact": "Full drain of the pool, ~$5.9M at current TVL.",
    "attackScenario": "Attacker deposits, re-enters via the callback, withdraws twice.",
    "recommendation": "Apply checks-effects-interactions or a reentrancy guard.",
    "poc": "RUNNABLE PoC: test/PoC.t.sol — `forge test` -> 3 passed / 0 failed.",
    "affectedCode": "src/Vault.sol:120-140",
    "cwe": "CWE-841",
}


def _bad(**over):
    out = dict(GOOD)
    out.update(over)
    return out


class TestSubmittability:
    """Immunefi's stated rejection criteria, enforced rather than assumed."""

    def test_complete_finding_is_submittable(self):
        ok, blockers = is_submittable(GOOD)
        assert ok and blockers == []

    def test_missing_poc_blocks(self):
        ok, blockers = is_submittable(_bad(poc=""))
        assert not ok
        assert any("no proof of concept" in b for b in blockers)

    def test_non_runnable_poc_blocks(self):
        """Pseudocode, step lists and bare scaffolds are rejected outright."""
        for text in ("N/A — informational", "See the description for steps",
                     "pseudocode only", "scaffold at test/Exploit.t.sol",
                     "TODO: write the exploit"):
            ok, blockers = is_submittable(_bad(poc=text))
            assert not ok, text
            assert any("not runnable" in b for b in blockers), text

    def test_missing_impact_blocks(self):
        ok, blockers = is_submittable(_bad(impact=""))
        assert any("no impact" in b for b in blockers) and not ok

    def test_missing_attack_scenario_blocks(self):
        ok, blockers = is_submittable(_bad(attackScenario=""))
        assert any("attack scenario" in b for b in blockers) and not ok

    def test_missing_recommendation_blocks(self):
        ok, _ = is_submittable(_bad(recommendation=""))
        assert not ok

    def test_three_line_description_blocks(self):
        ok, blockers = is_submittable(_bad(description="Too short."))
        assert not ok
        assert any("under three lines" in b for b in blockers)


class TestReportStructure:
    """Section order and content follow Immunefi's template."""

    def test_all_sections_present_in_order(self):
        md = immunefi_report(GOOD)
        # The heading is the TITLE, with no tier prefix: a standalone submission
        # has no findings table for `H-01` to index into. (#3466)
        order = ["# " + GOOD["title"], "## Bug Description", "### Brief/Intro",
                 "### Details",
                 "## Impact", "## Risk Breakdown", "## Recommendation",
                 "## References", "## Proof of Concept"]
        positions = [md.index(s) for s in order]
        assert positions == sorted(positions), md

    def test_details_falls_back_to_root_cause(self):
        """A finding carrying its narrative in rootCause must not render
        '*no details recorded*'."""
        md = immunefi_report(_bad(description="", rootCause="The real detail here."))
        assert "no details recorded" not in md
        assert "The real detail here." in md

    def test_root_cause_not_appended_twice_when_it_is_the_details(self):
        """Both Brief and Details are populated — a submission must stand alone,
        so a one-SENTENCE finding legitimately repeats itself (there is nothing
        shorter to say for the intro) rather than pointing the triager elsewhere.
        What must NOT happen is a third copy under a separate '**Root cause**'
        block."""
        md = immunefi_report(_bad(description="", rootCause="Only source."))
        assert "**Root cause**" not in md
        assert md.count("Only source.") == 2  # Brief/Intro + Details

    def test_brief_and_details_differ_for_a_multi_sentence_paragraph(self):
        """A description written as one multi-sentence paragraph must not render
        Brief/Intro and Details with the lead sentence repeated — the Brief is
        the lead sentence, and Details opens on the SECOND sentence. (#3342)"""
        desc = ("The fee weights are unconstrained. Nothing checks they sum to "
                "100. The reconciliation is commented out.")
        md = immunefi_report(_bad(description=desc))
        brief = md.split("### Brief/Intro")[1].split("### Details")[0]
        details = md.split("### Details")[1].split("## Impact")[0]
        assert "The fee weights are unconstrained." in brief
        assert "Nothing checks they sum to 100." not in brief  # only the lead sentence
        # Details no longer restates the lead sentence; it opens on the second.
        assert "The fee weights are unconstrained." not in details
        assert "Nothing checks they sum to 100." in details
        assert "The reconciliation is commented out." in details
        assert brief.strip() != details.strip()                # not identical

    def test_root_cause_appended_when_it_adds_information(self):
        md = immunefi_report(_bad(
            description="Para one.\n\nPara two.\n\nPara three.",
            rootCause="A distinct root cause."))
        assert "**Root cause**" in md
        assert "A distinct root cause." in md

    def test_brief_is_only_the_first_paragraph(self):
        md = immunefi_report(_bad(
            description="First para.\n\nSecond para.\n\nThird para."))
        brief = md.split("### Brief/Intro")[1].split("### Details")[0]
        assert "First para." in brief and "Second para." not in brief

    def test_details_does_not_restate_the_brief_paragraph(self):
        """Making the sections merely differ was not enough. (#3342)

        `_brief_intro` lifts paragraph one verbatim and Details re-rendered the
        whole description, so a report opened with the same paragraph twice, back
        to back. On one engagement that hit all nine High/Medium findings.
        """
        md = immunefi_report(_bad(
            description="First para.\n\nSecond para.\n\nThird para."))
        brief = md.split("### Brief/Intro")[1].split("### Details")[0]
        details = md.split("### Details")[1].split("## Impact")[0]

        assert "First para." in brief
        assert "First para." not in details, (
            "Details restates the Brief/Intro paragraph verbatim")
        # ...and nothing is lost: the remaining paragraphs are still there.
        assert "Second para." in details and "Third para." in details
        # Each paragraph appears exactly once across the two sections.
        section = brief + details
        for para in ("First para.", "Second para.", "Third para."):
            assert section.count(para) == 1, f"{para!r} rendered more than once"

    def test_single_paragraph_details_drops_the_repeated_lead_sentence(self):
        """The single-paragraph case is de-duplicated too. (#3342)

        `_brief_intro` lifts the lead SENTENCE, and Details used to re-render the
        whole paragraph, so the same opening sentence printed twice at the head
        of every finding written as one paragraph. The principal ruled that a
        defect: Details now opens on the SECOND sentence, and the lead sentence
        appears once, in the Brief.
        """
        desc = ("The fee weights are unconstrained. Nothing checks they sum to "
                "100. The reconciliation is commented out.")
        md = immunefi_report(_bad(description=desc))
        brief = md.split("### Brief/Intro")[1].split("### Details")[0]
        details = md.split("### Details")[1].split("## Impact")[0]
        assert "The fee weights are unconstrained." in brief
        # The Brief's lead sentence is NOT restated at the head of Details.
        assert not details.strip().startswith("The fee weights are unconstrained.")
        assert "The fee weights are unconstrained." not in details
        # Details opens on the second sentence and keeps the rest.
        assert details.strip().startswith("Nothing checks they sum to 100.")
        assert "The reconciliation is commented out." in details
        # The lead sentence renders exactly once across the two sections.
        assert (brief + details).count("The fee weights are unconstrained.") == 1

    def test_genuine_one_sentence_description_still_coincides(self):
        """The sole exception: a description that IS one sentence. (#3342)

        Stripping the Brief leaves nothing, so Details keeps the whole sentence
        and coincides with its Brief — there is nothing shorter to say, and the
        section must stay self-contained.
        """
        md = immunefi_report(_bad(
            description="The single deposit path has no reentrancy guard."))
        brief = md.split("### Brief/Intro")[1].split("### Details")[0]
        details = md.split("### Details")[1].split("## Impact")[0]
        assert "The single deposit path has no reentrancy guard." in brief
        assert "The single deposit path has no reentrancy guard." in details

    def test_root_cause_narrative_is_also_de_duplicated(self):
        """The narrative reaches Details via rootCause just as often. (#3342)"""
        md = immunefi_report(_bad(
            description="", rootCause="Lead para.\n\nSupporting para."))
        brief = md.split("### Brief/Intro")[1].split("### Details")[0]
        details = md.split("### Details")[1].split("## Impact")[0]
        assert "Lead para." in brief
        assert "Lead para." not in details
        assert "Supporting para." in details
        # rootCause IS the details here, so it must not be appended a third time.
        assert "**Root cause**" not in md

    def test_report_warns_about_mainnet_testing(self):
        """The guide makes testing on mainnet/public testnet a permanent ban."""
        assert "mainnet fork" in immunefi_report(GOOD)

    def test_missing_section_is_marked_not_padded(self):
        md = immunefi_report(_bad(recommendation=""))
        assert "*no remediation recorded*" in md


class TestWriteReports:
    def test_writes_one_file_per_finding_plus_index(self, tmp_path):
        report = {"meta": {}, "findings": [GOOD, _bad(id="M-01", poc="N/A",
                                                     severity="Medium")]}
        m = write_immunefi_reports(report, tmp_path)
        # Only the submittable one is written at all.
        assert m["written"] == 1
        assert m["excluded"] == 1
        assert (tmp_path / "immunefi" / "README.md").is_file()
        assert len(list((tmp_path / "immunefi").glob("*.md"))) == 2  # 1 + index

    def test_excluded_findings_get_no_file_but_are_listed(self, tmp_path):
        """A report that would be rejected on sight must not be written — but
        the omission has to be visible, not silent."""
        report = {"meta": {}, "findings": [_bad(id="M-01", poc="N/A")]}
        m = write_immunefi_reports(report, tmp_path)
        assert m["written"] == 0 and m["excluded"] == 1
        assert not list((tmp_path / "immunefi").glob("M-01*.md"))
        index = (tmp_path / "immunefi" / "README.md").read_text()
        assert "M-01" in index and "Findings with no submission" in index

    def test_out_of_scope_finding_gets_no_report(self, tmp_path):
        report = {"meta": {}, "findings": [_bad(id="M-02", status="out of scope")]}
        m = write_immunefi_reports(report, tmp_path)
        assert m["written"] == 0
        assert "out of scope" in m["excludedDetail"][0]["reasons"][0]

    def test_severity_ordering_puts_criticals_first(self, tmp_path):
        report = {"meta": {}, "findings": [
            _bad(id="L-01", severity="Low", title="Rounding loses one wei"),
            _bad(id="C-01", severity="Critical", title="Vault can be drained"),
        ]}
        m = write_immunefi_reports(report, tmp_path)
        # The tier id is back in the FILENAME (not the body), so severity
        # ordering survives an `ls` and `C-*.md` is a working glob. #3466 moved
        # it out of both; it only ever needed to leave the body, which a judge
        # reads with no findings table to resolve it against. (#3494)
        assert m["files"][0] == "immunefi/C-01-vault-can-be-drained.md"
        assert m["files"][1] == "immunefi/L-01-rounding-loses-one-wei.md"

    def test_informationals_excluded_by_default(self, tmp_path):
        report = {"meta": {}, "findings": [GOOD],
                  "informationals": [_bad(id="I-01")]}
        assert write_immunefi_reports(report, tmp_path)["written"] == 1
        assert write_immunefi_reports(
            report, tmp_path, include_informational=True)["written"] == 2

    def test_manifest_is_json_serialisable(self, tmp_path):
        m = write_immunefi_reports({"meta": {}, "findings": [GOOD]}, tmp_path)
        json.dumps(m)

    def test_index_links_are_relative_to_the_index_directory(self, tmp_path):
        """README.md lives inside immunefi/, so an `immunefi/`-prefixed link
        from it resolves to immunefi/immunefi/... and 404s."""
        write_immunefi_reports({"meta": {}, "findings": [GOOD]}, tmp_path)
        index_dir = tmp_path / "immunefi"
        index = (index_dir / "README.md").read_text()
        import re as _re
        for link in _re.findall(r"\]\(([^)]+)\)", index):
            assert not link.startswith("immunefi/"), link
            assert (index_dir / link).is_file(), link


class TestPocIsEmbedded:
    """Immunefi wants runnable code IN the submission — a triager should not
    have to clone a repository to read the exploit."""

    def test_source_is_inlined_verbatim(self, tmp_path):
        poc_dir = tmp_path / "test"
        poc_dir.mkdir()
        (poc_dir / "Exploit.t.sol").write_text("contract Exploit { /* pwn */ }")
        f = _bad(poc="RUNNABLE PoC: test/Exploit.t.sol - `forge test -vv` -> 1 passed")
        md = immunefi_report(f, repo=tmp_path)
        assert "```solidity" in md
        assert "contract Exploit { /* pwn */ }" in md

    def test_reproduce_command_is_extracted(self, tmp_path):
        (tmp_path / "test").mkdir()
        (tmp_path / "test" / "Exploit.t.sol").write_text("x")
        f = _bad(poc="RUNNABLE PoC: test/Exploit.t.sol - `forge test -vv` -> ok")
        md = immunefi_report(f, repo=tmp_path)
        assert "**Reproduce**" in md and "forge test -vv" in md

    def test_unreadable_poc_file_is_flagged_not_faked(self, tmp_path):
        f = _bad(poc="RUNNABLE PoC: test/Missing.t.sol - `forge test` -> ok")
        md = immunefi_report(f, repo=tmp_path)
        assert "could not be read" in md
        assert "attach it before sending" in md


class TestObservedResult:
    """The `poc` COMMAND is not the observed OUTPUT. The p5/p6 `poc` field is a
    bare "<path> forge test --match-path <path> -vv" run line, and the verbatim
    terminal output lives in `observedResult`. The template used to mislabel the
    raw `poc` string as "Observed result" and never read `observedResult`. (#3698)
    """

    #: The bare, unbackticked run line the p5/p6 harness records.
    BARE_POC = ("auditcore-p5/poc/PocX.t.sol forge test "
                "--match-path auditcore-p5/poc/PocX.t.sol -vv")

    def test_bare_poc_command_is_extracted_under_reproduce(self):
        md = immunefi_report(_bad(poc=self.BARE_POC))
        assert "**Reproduce**" in md
        assert "forge test --match-path auditcore-p5/poc/PocX.t.sol -vv" in md

    def test_raw_poc_command_is_never_labelled_observed_result(self):
        # Neither the bare form nor the narrative form may render the `poc`
        # string under an "Observed result" label. That label is reserved for
        # the terminal output in `observedResult`, and the section heading is
        # "## Observed Result".
        for poc in (self.BARE_POC,
                    "RUNNABLE PoC: test/X.t.sol - `forge test -vv` -> ok"):
            md = immunefi_report(_bad(poc=poc))
            assert "**Observed result**" not in md, poc

    def test_terminal_output_gets_its_own_fenced_section(self):
        output = ("$ forge test --match-path 'PocX.t.sol' -vv\n"
                  "Ran 1 test\n[PASS] test_x() (gas: 100)\n"
                  "Suite result: ok. 1 passed; 0 failed")
        md = immunefi_report(_bad(poc=self.BARE_POC, observedResult=output))
        assert "## Observed Result" in md
        section = md[md.index("## Observed Result"):]
        assert "```" in section and "Suite result: ok. 1 passed" in section
        # After Proof of Concept, never before it.
        assert md.index("## Proof of Concept") < md.index("## Observed Result")

    def test_prose_observed_result_is_not_fenced(self):
        note = ("POC UNVERIFIED — no standalone passing exploit test. "
                "Behaviour is recorded only in the ledger harness.")
        md = immunefi_report(_bad(poc=self.BARE_POC, observedResult=note))
        section = md[md.index("## Observed Result"):]
        body = section.split("\n\n", 1)[1]
        assert not body.lstrip().startswith("```")
        assert "POC UNVERIFIED" in body

    def test_absent_observed_result_produces_no_section(self):
        f = _bad(poc=self.BARE_POC)
        f.pop("observedResult", None)
        md = immunefi_report(f)
        assert "## Observed Result" not in md

    def test_empty_observed_result_produces_no_section(self):
        md = immunefi_report(_bad(poc=self.BARE_POC, observedResult=""))
        assert "## Observed Result" not in md


class TestRiskBreakdown:
    def test_confidence_is_never_shown(self):
        """An internal audit signal; volunteering it invites a down-triage."""
        md = immunefi_report(_bad(confidence="medium"))
        assert "onfidence" not in md

    def test_lists_every_applicable_privilege(self):
        f = _bad(attackScenario="the accounting agent or the operator can do this")
        md = immunefi_report(f)
        assert "accounting agent or operator" in md

    def test_negated_permissionless_is_not_claimed(self):
        """'they are NOT permissionless on this deployment' contains the word;
        matching it through the negation would put a false permissionless claim
        in front of a triager."""
        f = _bad(attackScenario="the entrypoints are not permissionless on this deployment")
        md = immunefi_report(f)
        # Anchored on the rendered PROSE. The breakdown no longer emits the raw
        # "none, permissionless" field value, so asserting its absence would
        # pass for free and guard nothing.
        assert "Any address can call it" not in md

    def test_genuine_permissionless_is_claimed(self):
        f = _bad(attackScenario="any unprivileged caller can trigger this")
        assert "Any address can call it, with no privileged role." in immunefi_report(f)

    def test_explicit_required_privilege_is_authoritative(self):
        """An audit-set requiredPrivilege must win over the keyword guess, so a
        conditional finding is never mislabelled permissionless by its prose."""
        f = _bad(
            requiredPrivilege="conditional — none IF the out-of-scope _dis is steerable",
            attackScenario="an unprivileged caller could then drain the treasury",
        )
        md = immunefi_report(f)
        # Verbatim, em dash and all. The field is the auditor's own words, and a
        # renderer that tidies them is a renderer that can change their meaning.
        # The output-glyph guard covers strings audit-core AUTHORS, not ones it
        # is handed.
        assert "conditional — none IF the out-of-scope _dis is steerable" in md
        assert "Any address can call it" not in md

    def test_minter_role_is_recognised(self):
        """A token whose only role is the minter must not read 'not recorded'."""
        f = _bad(attackScenario="a minter calls sendTransfer to drain the treasury")
        assert "minter" in immunefi_report(f)
        assert "not recorded" not in immunefi_report(f)

    def test_reproducibility_reflects_the_poc(self):
        """Both branches, so the sentence cannot silently stop distinguishing them."""
        assert "The PoC below passes on every run." in immunefi_report(GOOD)
        assert "reproducibility is not established" in immunefi_report(_bad(poc=""))


# ── threat-model readiness, not just report completeness ───────────────────

from audit_core.phases.p8_reporting.immunefi_reports import (  # noqa: E402
    submission_readiness,
)

PERMISSIONLESS = _bad(
    attackScenario="any unprivileged caller can trigger this in one transaction")


class TestSubmissionReadiness:
    """`is_submittable` only ever checked whether the REPORT was complete. It
    never asked whether the FINDING is valid for a bounty — so a finding with a
    perfect passing PoC was reported 'ready to submit' on threat-model grounds
    that were never checked, and would be closed as admin abuse on arrival."""

    def test_permissionless_finding_is_ready(self):
        state, blockers, caveats = submission_readiness(PERMISSIONLESS)
        assert state == "ready" and blockers == [] and caveats == []

    def test_trusted_role_finding_is_not_ready(self):
        f = _bad(attackScenario="the operator submits the crafted instruction")
        state, _, caveats = submission_readiness(f)
        assert state == "needs-argument"
        assert any("must hold" in c for c in caveats)

    def test_trusted_role_without_escalation_says_do_not_submit(self):
        f = _bad(attackScenario="the operator can drain the vault")
        _, _, caveats = submission_readiness(f)
        assert any("do not submit" in c for c in caveats)

    def test_trusted_role_with_escalation_says_argue_it_explicitly(self):
        """The difference between 'the admin can rug' (excluded everywhere) and
        'a compromised key escapes the control built to contain it'."""
        f = _bad(attackScenario=(
            "the operator submits a mutated instruction that defeats the control "
            "provided by allowedInstrRoot and its timelock"))
        _, _, caveats = submission_readiness(f)
        assert any("EXPLICITLY" in c for c in caveats)

    def test_unverified_precondition_is_surfaced(self):
        f = _bad(impact="the loss leg is out of scope and was not demonstrated",
                 attackScenario="any unprivileged caller can do this")
        state, _, caveats = submission_readiness(f)
        assert state == "needs-argument"
        assert any("could NOT verify" in c for c in caveats)

    def test_no_poc_is_blocked_not_merely_caveated(self):
        state, blockers, _ = submission_readiness(_bad(poc="N/A"))
        assert state == "blocked" and blockers

    def test_out_of_scope_is_blocked(self):
        state, blockers, _ = submission_readiness(_bad(status="out of scope"))
        assert state == "blocked"
        assert "out of scope" in blockers[0]


class TestReadinessDrivesTheOutput:
    def test_needs_argument_report_integrates_the_scope_argument(self, tmp_path):
        """The scope argument is written INTO the report body, not parked in a
        removable "argue this before sending" banner a finished report never
        benefits from."""
        f = _bad(id="H-01", attackScenario="the operator submits the instruction")
        m = write_immunefi_reports({"meta": {}, "findings": [f]}, tmp_path)
        assert m["written"] == 1 and m["ready"] == 0 and m["needsArgument"] == 1
        md = (tmp_path / "immunefi" / m["files"][0].split("/")[-1]).read_text()
        assert "ARGUE THIS BEFORE SENDING" not in md
        assert "Scope and preconditions" in md
        assert "operator" in md

    def test_ready_report_has_no_scope_caveats(self, tmp_path):
        m = write_immunefi_reports(
            {"meta": {}, "findings": [dict(PERMISSIONLESS, id="H-09")]}, tmp_path)
        assert m["ready"] == 1 and m["needsArgument"] == 0
        md = (tmp_path / "immunefi" / m["files"][0].split("/")[-1]).read_text()
        assert "ARGUE THIS BEFORE SENDING" not in md
        assert "Scope and preconditions" not in md

    def test_index_separates_ready_from_needs_argument(self, tmp_path):
        report = {"meta": {}, "findings": [
            dict(PERMISSIONLESS, id="H-09"),
            _bad(id="H-01", attackScenario="the operator submits the instruction"),
        ]}
        write_immunefi_reports(report, tmp_path)
        index = (tmp_path / "immunefi" / "README.md").read_text()
        assert "1 ready to submit" in index
        assert "needs argument" in index
        assert "What must be argued before sending" in index


# ── orphan pruning on re-run (#3274) ──────────────────────────────────────

class TestOrphanedReportsArePruned:
    """A re-run must be able to RETRACT a report, not only add one.

    A filename embeds the report id and the title slug, both of which move: a
    severity re-grade renames H-01 to M-09. The H-01 file stayed behind, so the
    directory held the same finding twice, under two ids and two contradictory
    severities, with nothing marking which was current.
    """

    def _finding(self, fid, title, severity):
        return {
            "id": fid, "title": title, "severity": severity,
            "poc": "Reproduced. Run `forge test --match-path test/X.t.sol -vv`.",
            "impact": "Funds are lost.", "attackScenario": "Attacker calls f().",
            "recommendation": "Add the check.",
            "description": "line one\nline two\nline three",
        }

    def test_a_report_retitled_by_a_rewrite_leaves_no_stale_copy(self, tmp_path):
        # The filename carries the tier id again (#3494), so BOTH a re-grade and
        # a retitle rename the file. This exercises both at once, which is the
        # harder case for the pruning.
        first = {"meta": {}, "findings": [
            self._finding("H-01", "Merkle leaf does not commit state length", "high")]}
        write_immunefi_reports(first, tmp_path)
        stale_name = "H-01-merkle-leaf-does-not-commit-state-length.md"
        assert (tmp_path / "immunefi" / stale_name).is_file()

        second = {"meta": {}, "findings": [
            self._finding("M-09", "Merkle proof omits the state length", "medium")]}
        result = write_immunefi_reports(second, tmp_path)

        names = {p.name for p in (tmp_path / "immunefi").glob("*.md")}
        assert stale_name not in names, (
            "the pre-rewrite report survived; the directory now holds the same "
            "finding twice")
        assert "M-09-merkle-proof-omits-the-state-length.md" in names
        assert stale_name in result["removedStale"]

    def test_the_index_is_never_deleted_as_an_orphan(self, tmp_path):
        report = {"meta": {}, "findings": [self._finding("M-01", "t", "medium")]}
        write_immunefi_reports(report, tmp_path)
        write_immunefi_reports(report, tmp_path)
        assert (tmp_path / "immunefi" / "README.md").exists()

    def test_a_rerun_with_identical_input_removes_nothing(self, tmp_path):
        report = {"meta": {}, "findings": [self._finding("M-01", "t", "medium")]}
        write_immunefi_reports(report, tmp_path)
        assert write_immunefi_reports(report, tmp_path)["removedStale"] == []


# -- #3281: privilege gate, row length, blank-writeup guidance ----------------

def test_permissionless_finding_is_not_labelled_trusted_role():
    """`_required_privilege` returns the auditor's words verbatim, so the gate
    must fold case. A capitalised "None ..." flipped four permissionless High
    findings to "reported as a trusted-role / centralization risk".
    """
    from audit_core.phases.p8_reporting.immunefi_reports import immunefi_report

    for spelling in ("none", "None", "NONE", "  None — permissionless", "N/A"):
        md = immunefi_report({
            "id": "H-01", "title": "Dead sentinel prices any cToken as tokens[0]",
            "severity": "High", "requiredPrivilege": spelling,
            "impact": "Arbitrary collateral mis-valuation.",
            "attackScenario": "List a market before registering its oracle config.",
            "recommendation": "Store index+1 and treat 0 as not-found.",
            "description": "x\ny\nz\n" + "d" * 250,
            "poc": "test/OracleFindings.t.sol",
        }, meta={})
        assert "trusted-role / centralization risk" not in md, (
            f"{spelling!r} was treated as role-gated"
        )


def test_role_gated_finding_still_gets_its_paragraph():
    from audit_core.phases.p8_reporting.immunefi_reports import immunefi_report

    md = immunefi_report({
        "id": "M-01", "title": "Oracle owner can repoint a live market",
        "severity": "Medium", "requiredPrivilege": "oracle owner",
        "impact": "Total loss.", "attackScenario": "Owner calls addTokens.",
        "recommendation": "Timelock it.", "description": "a\nb\nc\n" + "d" * 250,
        "poc": "test/OracleFindings.t.sol",
    }, meta={})
    assert "oracle owner" in md


def test_assets_at_risk_row_does_not_swallow_a_paragraph():
    """A single-paragraph impact has no newline, so `splitlines()[0]` put 900
    characters inside one table cell."""
    from audit_core.phases.p8_reporting.immunefi_reports import _one_liner

    para = ("Arbitrary collateral mis-valuation across the whole system. "
            "Comptroller._setCollateralFactor and borrowAllowed both rely on a "
            "zero price to reject an unpriced market. " + "x" * 500)
    out = _one_liner(para)
    assert len(out) <= 181, len(out)
    assert "\n" not in out
    assert out.startswith("Arbitrary collateral mis-valuation across the whole system.")


def test_one_liner_does_not_split_on_a_decimal():
    from audit_core.phases.p8_reporting.immunefi_reports import _one_liner

    assert _one_liner("Matched at 0.833 confidence. Next sentence.") == (
        "Matched at 0.833 confidence."
    )


def test_all_blank_prose_reports_the_missing_authoring_step():
    """Four per-field reasons read as though the finding were at fault."""
    from audit_core.phases.p8_reporting.immunefi_reports import is_submittable

    ok, blockers = is_submittable({"id": "H-01", "poc": "test/A.t.sol"})
    assert ok is False
    assert len(blockers) == 1
    assert "apply_report_writeups" in blockers[0]


# ── #3290: domain vocabulary must not read as a privilege gate ──────────────
# On an NFT-rental target, prose like "the card owner's deposit" and "only for the
# current owner" tripped the bare `\bowner\b` pattern, so 6 of 9 genuinely
# permissionless findings rendered `| Required privilege | owner / admin |` and
# bug_reports filed them as needs-argument advising "do not submit" — in documents
# whose own impact paragraph said "permissionless".

from audit_core.phases.p8_reporting.immunefi_reports import (  # noqa: E402
    _required_privilege,
)


class TestPrivilegeInferenceIgnoresDomainVocabulary:
    def test_explicit_permissionless_claim_outranks_a_role_noun(self):
        got = _required_privilege({
            "impact": "A permissionless, permanent per-card bidding DoS.",
            "description": "newRental constrains the price only for the CURRENT OWNER.",
        })
        assert got.startswith("none, permissionless"), got

    def test_possessive_role_noun_is_not_a_gate(self):
        """'any card owner's deposit' says who owns the value, not who may call."""
        got = _required_privilege({
            "attackScenario": "attacker deposits then calls newRental",
            "impact": "Anyone confiscates any card owner's entire deposit.",
        })
        assert "owner / admin" not in got, got

    def test_benefactive_leadin_is_not_a_gate(self):
        got = _required_privilege({
            "description": "The premium is credited only for the current owner.",
        })
        assert "owner / admin" not in got, got

    def test_explicit_field_still_authoritative(self):
        assert _required_privilege(
            {"requiredPrivilege": "none — permissionless",
             "description": "onlyOwner gates this"},
        ) == "none — permissionless"


class TestPrivilegeInferenceStillCatchesRealRoles:
    """The carve-out must not cost genuine trusted-role detection."""

    def test_code_identifier_is_unconditional(self):
        assert "owner / admin" in _required_privilege(
            {"description": "Only the owner can call this; onlyOwner gates it."})

    def test_bare_noun_as_actor_is_a_gate(self):
        assert "minter" in _required_privilege(
            {"attackScenario": "a minter calls sendTransfer to drain the treasury"})

    def test_compromised_key_wording_is_a_gate(self):
        assert "owner / admin" in _required_privilege(
            {"description": "A compromised admin key escapes its bound."})

    def test_negated_permissionless_does_not_claim_permissionless(self):
        got = _required_privilege(
            {"impact": "These functions are NOT permissionless on this deployment."})
        assert "permissionless" not in got or got == "not recorded", got


# ── the affected-code section carries the code, not just a locus ────────────
# A reference like "src/Vault.sol:120-140" made a reader clone the repository
# to see the claim. That is the same failure `_embed_poc` exists to prevent,
# and it bites harder here: the affected code IS the claim.

from audit_core.phases.p8_reporting.immunefi_reports import (  # noqa: E402
    _embed_affected_code,
)

_VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    uint256 public constant FEE_BPS = 30;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        balanceOf[msg.sender] -= amount;
    }
}
"""


@pytest.fixture
def vault_repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(_VAULT)
    return tmp_path


class TestAffectedCodeIsInlined:
    def test_explicit_range_is_honoured_exactly(self, vault_repo):
        out = _embed_affected_code({"affectedCode": "src/Vault.sol:11-14"}, vault_repo)
        assert "```solidity" in out
        assert "msg.sender.call{value: amount}" in out
        assert "function deposit" not in out, "range must not spill into a neighbour"

    def test_a_bare_line_shows_its_enclosing_function(self, vault_repo):
        """A fixed window cuts mid-statement and can show more of the NEXT
        function than of the one the finding is about."""
        out = _embed_affected_code({"affectedCode": "src/Vault.sol:13"}, vault_repo)
        assert "function withdraw(uint256 amount) external {" in out
        assert out.count("function ") == 1, "only the enclosing function"

    def test_a_line_outside_any_function_falls_back_to_a_window(self, vault_repo):
        """A constant has no enclosing declaration; report the neighbourhood."""
        out = _embed_affected_code({"affectedCode": "src/Vault.sol:5"}, vault_repo)
        assert "FEE_BPS" in out

    def test_a_symbol_reference_ends_at_the_closing_brace(self, vault_repo):
        out = _embed_affected_code({"affectedCode": "src/Vault.sol:withdraw()"}, vault_repo)
        assert "function withdraw" in out
        assert "function deposit" not in out

    def test_lines_are_numbered_so_a_file_line_ref_can_be_matched(self, vault_repo):
        out = _embed_affected_code({"affectedCode": "src/Vault.sol:11-14"}, vault_repo)
        assert "11  " in out and "14  " in out

    def test_the_original_locus_is_preserved(self, vault_repo):
        """dedup.py parses it, and a reader greps for it."""
        out = _embed_affected_code({"affectedCode": "src/Vault.sol:11-14"}, vault_repo)
        assert out.startswith("src/Vault.sol:11-14")

    def test_an_unreadable_file_states_the_gap(self, vault_repo):
        """Never degrade silently to a reference-only section that looks
        intentional."""
        out = _embed_affected_code({"affectedCode": "src/Gone.sol:1-3"}, vault_repo)
        assert "src/Gone.sol:1-3" in out
        assert "could not be read" in out

    def test_a_stale_symbol_states_the_gap(self, vault_repo):
        out = _embed_affected_code({"affectedCode": "src/Vault.sol:notThere()"}, vault_repo)
        assert "was not found" in out

    def test_no_affected_code_renders_nothing(self, vault_repo):
        assert _embed_affected_code({}, vault_repo) == ""

    def test_a_huge_range_is_capped_and_says_so(self, tmp_path):
        (tmp_path / "big.sol").write_text("\n".join(f"uint x{i};" for i in range(500)))
        out = _embed_affected_code({"affectedCode": "big.sol:1-400"}, tmp_path)
        assert "Truncated at 60 lines" in out

    def test_the_report_embeds_it(self, vault_repo):
        md = immunefi_report(_bad(affectedCode="src/Vault.sol:11-14"), repo=vault_repo)
        assert "**Affected code**" in md
        assert "msg.sender.call{value: amount}" in md


from pathlib import Path as _Path  # noqa: E402

from audit_core.phases.p8_reporting.immunefi_reports import (  # noqa: E402
    affected_code_readable,
    source_roots,
)
from audit_core.phases.p8_reporting.immunefi_reports import (
    write_immunefi_reports as _write_reports,
)


class TestNestedProjectSourcesResolve:
    """#3455 — p4 records paths relative to the PROJECT, so a nested layout made
    every locus unresolvable: 46 reports carried a "could not be read"
    placeholder and 33 were still marked ready to submit."""

    def _repo(self, tmp_path):
        # `<repo>/contracts/` holds the project; findings say `contracts/X.sol`.
        src = tmp_path / "contracts" / "contracts"
        src.mkdir(parents=True)
        (src / "Basket.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract Basket {\n    function mint() external {}\n}\n")
        return tmp_path

    def test_the_nested_project_root_is_found(self, tmp_path):
        repo = self._repo(tmp_path)
        roots = source_roots(repo)
        assert affected_code_readable(
            {"affectedCode": "contracts/Basket.sol:2"}, roots)

    def test_an_unresolvable_locus_is_reported(self, tmp_path):
        roots = source_roots(tmp_path)
        assert not affected_code_readable(
            {"affectedCode": "contracts/Nope.sol:2"}, roots)

    def test_no_workspace_means_no_verdict(self):
        # With no repo there is nothing to resolve against, so nothing can be
        # concluded -- a fixture must not be blocked for it.
        assert affected_code_readable({"affectedCode": "x.sol:1"}, source_roots(None))

    def test_an_unreadable_locus_blocks_ready(self, tmp_path):
        finding = {
            "id": "C-01", "severity": "critical", "title": "drain",
            "affectedCode": "contracts/Nope.sol:2",
            "poc": "function test_x() public { vm.prank(a); t.drain(); assertGt(x, y); }",
            "impact": "all funds", "attackScenario": "anyone calls drain",
            "recommendation": "add a check",
            "description": "a\nb\nc\nd\ne\n" * 20,
        }
        res = _write_reports({"findings": [finding]}, tmp_path, repo=tmp_path)
        assert res["affectedCodeUnread"] == 1
        assert res["ready"] == 0
        assert any("could not be read" in r
                   for e in res["excludedDetail"] for r in e["reasons"])

    def test_an_explicit_source_root_wins(self, tmp_path):
        repo = self._repo(tmp_path)
        roots = source_roots(repo)
        assert roots[0] == _Path(repo) / "."
        # The scope's declared root is tried first when present.
        scoped = source_roots(repo, {"target": {"projectRoot": "contracts"}})
        assert scoped[0] == _Path(repo) / "contracts"


# ── #3671: the escape hatch had a reader and no writer ─────────────────────


class TestRequiredPrivilegeIsReachable:
    """#3539 added `requiredPrivilege` because the prose heuristic mislabels a
    permissionless finding whose write-up mentions the owner. All four routes
    into the field were blocked, so the heuristic was always in charge: three
    findings reachable from a fresh EOA shipped stamped "An attacker must
    already hold owner / admin"."""

    def test_the_field_has_a_writer(self):
        import dataclasses

        from audit_core.models import PreFilledFinding, ReportFinding
        from audit_core.phases.p8_reporting.automated_report_prep import (
            _AUTHORABLE_FIELDS,
        )
        from audit_core.phases.p8_reporting.report_proposals import (
            _FINDING_FIELDS,
            _SCHEMA_HINT,
        )

        for model in (PreFilledFinding, ReportFinding):
            names = {f.name for f in dataclasses.fields(model)}
            assert {"requiredPrivilege", "access", "pocVerified"} <= names, model
        assert "requiredPrivilege" in _AUTHORABLE_FIELDS
        assert "requiredPrivilege" in _FINDING_FIELDS
        assert "requiredPrivilege" in _SCHEMA_HINT

    def test_8a_seeds_it_from_p7(self):
        from audit_core.phases.p8_reporting.automated_report_prep import (
            prefill_finding_templates,
        )

        pf = prefill_finding_templates([{
            "id": "CAND-1", "title": "t", "access": "permissionless",
            "poc": {"file": "test/E.t.sol", "verified": True},
        }], [])[0]
        assert pf.access == "permissionless"
        assert pf.pocVerified is True

    def test_a_scaffold_is_not_a_verified_poc(self):
        from audit_core.phases.p8_reporting.automated_report_prep import (
            prefill_finding_templates,
        )

        pf = prefill_finding_templates([{
            "id": "CAND-1", "title": "t",
            "poc": {"file": "x.t.sol.scaffold", "verified": True,
                    "scaffold": True},
        }], [])[0]
        assert pf.pocVerified is False

    def test_the_poc_route_survives_the_flattening(self):
        # `_poc_to_text` turns p6's dict into prose before it reaches the
        # report, so all 29 findings arrived with `poc` a string and #3539's
        # DISPOSITIVE route could never fire on the artefact it targets.
        from audit_core.phases.p8_reporting.immunefi_reports import (
            _poc_proves_permissionless,
            _required_privilege,
        )

        flattened = {
            "poc": "test/E.t.sol forge test --match-path test/E.t.sol",
            "pocVerified": True,
            "attackScenario": "the owner cannot prevent this; any caller wins",
        }
        assert _poc_proves_permissionless(flattened)
        assert _required_privilege(flattened) == "none, permissionless"

    def test_both_predicates_now_agree_on_a_qualified_label(self):
        # `_trusted_role_concern` matched the label exactly and
        # `_risk_breakdown` matched its prefix, so a qualified label rendered
        # "Any address can call it" AND the trusted-admin caveat, in one
        # document.
        from audit_core.phases.p8_reporting.immunefi_reports import (
            _risk_breakdown,
            _trusted_role_concern,
            is_permissionless,
            permissionless_qualifier,
        )

        label = "none, permissionless (prose also mentions: owner)"
        assert is_permissionless(label)
        assert permissionless_qualifier(label) == "(prose also mentions: owner)"
        f = _bad(requiredPrivilege=label)
        assert _trusted_role_concern(f) == ""
        breakdown = _risk_breakdown(f)
        assert "Any address can call it" in breakdown
        assert "(prose also mentions: owner)" in breakdown
        assert "must already hold" not in breakdown

    def test_a_conditional_label_is_still_not_permissionless(self):
        from audit_core.phases.p8_reporting.immunefi_reports import (
            is_permissionless,
        )

        assert not is_permissionless("conditional: the pool must be empty")
        assert not is_permissionless("owner / admin")
        assert not is_permissionless("not recorded")


class TestAnAuthorWrittenNoPrivilegeFieldIsNotARole:
    """#3772: `requiredPrivilege: "None."` read as a privileged role.

    `is_permissionless` knew only the label this module GENERATES ("none,
    permissionless"), and `_required_privilege` returns an explicit field
    verbatim. So every hand-written way of saying "no role is needed" fell
    through to the trusted-role gate: on the reported run all 28 submissions
    came back `needsArgument`, each advising the operator that a finding whose
    own field says "None. Any address can submit the operation" may be
    trusted-role abuse.
    """

    ABSENT = (
        "None.",
        "None",
        "",
        "None. Any address can submit the operation, and it needs no prior "
        "relationship with the victim.",
        "None beyond obtaining sponsorship from a paymaster.",
        "None inside the EntryPoint, because the path is not reachable there.",
        "no privilege",
        "No privileges required",
        "unprivileged",
        "any address",
        "Anyone",
        "permissionless",
        "N/A",
        "-",
    )

    #: The gate exists for these and must keep firing on them.
    PRESENT = (
        "the contract owner",
        "owner / admin",
        "DEFAULT_ADMIN_ROLE",
        "the governance timelock",
        "The aggregator must be staked and named in a bundle, which is the "
        "normal aggregated-operation flow.",
        "The paymaster's own owner. There is no attacker and no third-party "
        "path.",
        "not recorded",
        "conditional: the pool must be empty",
    )

    def test_absence_vocabulary_is_not_a_privilege(self):
        from audit_core.phases.p8_reporting.immunefi_reports import (
            is_permissionless,
        )

        for value in self.ABSENT:
            assert is_permissionless(value), value

    def test_a_named_role_is_still_a_privilege(self):
        from audit_core.phases.p8_reporting.immunefi_reports import (
            is_permissionless,
        )

        for value in self.PRESENT:
            # "not recorded" and "conditional …" are not permissionless either;
            # `_trusted_role_concern` exempts them by their own routes.
            assert not is_permissionless(value), value

    def test_a_none_finding_is_ready_to_submit(self):
        from audit_core.phases.p8_reporting.immunefi_reports import (
            submission_readiness,
        )

        for value in ("None.", "", "None. Any address can submit the "
                      "operation, and it needs no prior relationship with the "
                      "victim."):
            state, blockers, caveats = submission_readiness(
                _bad(requiredPrivilege=value))
            assert (state, blockers, caveats) == ("ready", [], []), value

    def test_a_role_gated_finding_still_needs_an_argument(self):
        from audit_core.phases.p8_reporting.immunefi_reports import (
            submission_readiness,
        )

        for value in ("the contract owner", "DEFAULT_ADMIN_ROLE",
                      "The aggregator must be staked and named in a bundle."):
            state, _, caveats = submission_readiness(
                _bad(requiredPrivilege=value))
            assert state == "needs-argument", value
            assert any("must hold" in c for c in caveats), value

    def test_the_caveat_sentence_is_well_formed(self):
        # It read "the attacker must hold: None. Any address can submit the
        # operation., and no escalation …": the field's own full stop against
        # the next clause's comma, and a second ", and" running on from a value
        # that already had one.
        from audit_core.phases.p8_reporting.immunefi_reports import (
            _trusted_role_concern,
        )

        caveat = _trusted_role_concern(_bad(
            requiredPrivilege="The aggregator must be staked and named in a "
                              "bundle, which is the normal flow."))
        assert caveat.startswith(
            "the attacker must hold: The aggregator must be staked and named "
            "in a bundle, which is the normal flow. The report argues no "
            "escalation past that role's intended authority.")
        assert ".," not in caveat
        assert ".." not in caveat
        assert ";" not in caveat
        assert "—" not in caveat

    def test_the_report_body_does_not_claim_a_none_role(self):
        from audit_core.phases.p8_reporting.immunefi_reports import (
            _risk_breakdown,
            _scope_and_preconditions,
        )

        f = _bad(requiredPrivilege="None. Any address can submit the "
                                   "operation.")
        breakdown = _risk_breakdown(f)
        assert "Any address can call it, with no privileged role." in breakdown
        assert "must already hold" not in breakdown
        # No trusted-role / centralization paragraph on a permissionless bug.
        assert "trusted-role" not in _scope_and_preconditions(f)

    def test_a_role_gated_body_interpolates_cleanly(self):
        from audit_core.phases.p8_reporting.immunefi_reports import (
            _risk_breakdown,
            _scope_and_preconditions,
        )

        f = _bad(requiredPrivilege="the contract owner.")
        assert "An attacker must already hold the contract owner." in (
            _risk_breakdown(f))
        scope = _scope_and_preconditions(f)
        assert "hold **the contract owner**. No escalation" in scope

    def test_the_generated_label_keeps_its_qualifier(self):
        # An explicit field is free prose, not a parenthetical: slicing
        # len("none, permissionless") characters off "None. Any address can
        # submit the operation" returns a fragment cut mid-word.
        from audit_core.phases.p8_reporting.immunefi_reports import (
            permissionless_qualifier,
        )

        assert permissionless_qualifier(
            "none, permissionless (prose also mentions: owner)"
        ) == "(prose also mentions: owner)"
        assert permissionless_qualifier(
            "None. Any address can submit the operation") == ""
