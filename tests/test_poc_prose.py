"""The human-readable text inside an inlined PoC. (#3496)

A per-finding submission inlines its exploit's source verbatim, so the PoC's
comments, `assert*` messages and `emit log_*` labels are read as part of the
argument -- and they were the one half of that document the prose pass never
touched. The report body carried 0 em dashes and the 1,026 inlined comment lines
carried 82.

Style is the small half. The large half is that nothing swept PoC text when a
finding was corrected, so a retracted claim shipped inside the evidence block,
where it reads as machine-verified fact.
"""

from __future__ import annotations

from audit_core.phases.p8_reporting.immunefi_reports import (
    poc_retracted_wording,
    superseded_texts,
)
from audit_core.phases.p8_reporting.poc_prose import (
    normalise_poc_prose,
    poc_prose_spans,
    retracted_wording,
)

#: The reported shape: a log label and an assertion message both still stating a
#: claim the finding retracted, plus an unrelated assertion that must stay quiet.
REPORTED = '''\
// The per-finding PoCs prove each link in isolation. These prove the CHAINS —
// one test that executes every link in sequence.
function test_sweep() public {
    uint256 gained = attacker.balance - before;
    emit log_named_uint("the Zero-capital-sweep-TempusController finding: YBT swept by a caller who deposited nothing", gained);
    assertEq(gained, 100e18, "the Zero-capital-sweep finding: attacker YBT delta equals the full stranded position");
    assertGt(a - b, 0, "the residue is single-sided");
}
'''

SUPERSEDED = [
    "the sweep is zero capital: an attacker who deposited nothing can sweep "
    "the stranded position",
]


class TestOnlyProseIsTouched:
    """Changing what a test asserts is falsifying evidence; changing how it
    describes itself is editing. The line between the two is this span set."""

    def test_the_spans_are_comments_messages_and_labels(self):
        spans = [REPORTED[s:e] for s, e in poc_prose_spans(REPORTED)]
        joined = " ".join(spans)
        assert "prove each link in isolation" in joined     # line comment
        assert "YBT swept by a caller" in joined            # log label
        assert "attacker YBT delta equals" in joined        # assert message
        # And nothing executable.
        assert "attacker.balance" not in joined
        assert "100e18" not in joined
        assert "assertGt" not in joined

    def test_a_rewrite_leaves_the_assertion_bit_identical(self):
        out, count = normalise_poc_prose(REPORTED)
        assert count == 1
        assert "uint256 gained = attacker.balance - before;" in out
        assert "assertEq(gained, 100e18," in out
        assert "assertGt(a - b, 0," in out

    def test_the_dash_policy_reaches_the_comment(self):
        # The report body converts these deliberately, so an inlined PoC that
        # keeps them makes one document read in two registers.
        out, _ = normalise_poc_prose(REPORTED)
        assert "—" not in out
        assert "prove the CHAINS -" in out

    def test_a_dash_inside_code_is_not_punctuation_and_survives(self):
        src = "uint256 d = a - b;\n// a — b\n"
        out, count = normalise_poc_prose(src)
        assert count == 1
        assert "uint256 d = a - b;" in out

    def test_empty_and_prose_free_sources_are_no_ops(self):
        assert normalise_poc_prose("") == ("", 0)
        assert normalise_poc_prose("uint256 x = 1;") == ("uint256 x = 1;", 0)


class TestARetractedClaimIsFlagged:
    """The highest-value half. A stale claim in an assertion string is worse
    than a stale claim in prose, because it looks machine-verified — and it
    renders directly beneath the paragraph that supersedes it."""

    def test_both_reported_lines_are_caught(self):
        hits = retracted_wording(REPORTED, SUPERSEDED)
        lines = {h["line"] for h in hits}
        assert lines == {5, 6}, hits

    def test_the_slugified_title_matches_the_plain_wording(self):
        # `Zero-capital-sweep-TempusController` is the old title as a slug. If
        # hyphens do not split, that token matches nothing and the assertion
        # label ships unflagged while the log line beside it is caught.
        hits = retracted_wording(
            '  assertEq(x, 1, "Zero-capital-sweep holds");\n',
            ["the sweep is zero capital"])
        assert hits and "sweep" in hits[0]["phrase"]

    def test_an_unrelated_assertion_is_not_flagged(self):
        hits = retracted_wording(
            '  assertGt(a, 0, "the residue is single-sided");\n', SUPERSEDED)
        assert hits == []

    def test_one_shared_word_is_a_coincidence_not_a_retraction(self):
        # Flagging on a single common word would flag every PoC in the suite.
        assert retracted_wording(
            '  assertEq(x, 1, "the position updates");\n', SUPERSEDED) == []

    def test_an_identifier_named_after_the_old_claim_is_not_flagged(self):
        # Renaming an identifier is a code change, not an edit, so the sweep
        # stays out of the executable half.
        assert retracted_wording(
            "  uint256 zeroCapitalSweepStrandedPosition = 1;\n", SUPERSEDED) == []

    def test_nothing_superseded_means_nothing_to_sweep(self):
        assert retracted_wording(REPORTED, []) == []
        assert retracted_wording("", SUPERSEDED) == []

    def test_it_reports_and_never_rewrites(self):
        # The repair is to re-run the PoC against the corrected model; silently
        # relabelling would hide the contradiction rather than resolve it.
        out, _ = normalise_poc_prose(REPORTED)
        assert "Zero-capital-sweep" in out


class TestTheCorrectionHistoryFeedsTheSweep:
    """#3491 records what a correction superseded; #3496 is the same stale-after
    -correction bug in the other artefact."""

    def test_justification_history_supplies_the_prior_text(self):
        finding = {
            "justificationHistory": [
                {"field": "justification",
                 "supersededText": "zero capital: the attacker only polls"},
            ],
            "previousTitle": "Zero-capital sweep",
        }
        texts = superseded_texts(finding)
        assert "zero capital: the attacker only polls" in texts
        assert "Zero-capital sweep" in texts

    def test_a_finding_with_no_history_sweeps_nothing(self, tmp_path):
        assert superseded_texts({}) == []
        assert poc_retracted_wording({"poc": "x"}, tmp_path) == []

    def test_the_poc_file_is_read_and_reported_with_its_path(self, tmp_path):
        (tmp_path / "Exploit.t.sol").write_text(REPORTED)
        finding = {
            "poc": "see test/Exploit.t.sol for the run",
            "justificationHistory": [{"supersededText": SUPERSEDED[0]}],
        }
        (tmp_path / "test").mkdir()
        (tmp_path / "test" / "Exploit.t.sol").write_text(REPORTED)
        hits = poc_retracted_wording(finding, tmp_path)
        assert hits and all(h["file"].endswith("Exploit.t.sol") for h in hits)
