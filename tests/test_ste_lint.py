"""The vendored STE linter must not score code as English prose.

`.claude/skills/ste-plain-writing/` is vendored from
https://github.com/Ryuketsukami/ste-plain-writing (MIT). The one local change is
in ``strip_code``, and it exists because audit-core's per-finding reports inline
the Phase-6 Solidity PoC.

Upstream ``strip_code`` removes only ``` fences and backtick spans. Everything
else — an indented block, a ``///`` natspec line, a ``//`` comment — was counted
as prose. On a real finding that made 73 of 127 "violations" Solidity comment
lines, so the file scored 13.85 where its true prose score was 6.00. A linter
that mismeasures the artefact by 2x is worse than none, because the number
invites tuning against it.

These tests pin the fix. They do not re-test upstream's detector set.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

_LINT = (Path(__file__).resolve().parents[1]
         / ".claude" / "skills" / "ste-plain-writing" / "scripts" / "ste_lint.py")


def _load():
    spec = importlib.util.spec_from_file_location("ste_lint", _LINT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ste = _load()

_PROSE = "The guard is wrong. It compares an absolute balance, not the delta.\n"

_SOLIDITY_COMMENTS = """
    /// @notice One clearly-labelled test per root cause. Every test asserts BOTH
    ///         the concrete breach AND a measured-impact quantity, so that a
    ///         green run is positive evidence the bug reproduces.
    // ==================================================================    // RC-1  POST-DEPOSIT SHARE PRICING
    // supplyTokenTo:211 moves the tokens in, :214 mints afterwards, and
    // _tokenToShares:157 prices against the LIVE inner balance.
    // =================================================================="""


class TestSkillIsVendored:
    def test_linter_and_licence_are_present(self):
        assert _LINT.is_file()
        assert (_LINT.parents[1] / "LICENSE").is_file(), "MIT licence must ship"
        assert (_LINT.parents[1] / "SKILL.md").is_file()


class TestCodeIsNotScoredAsProse:
    """The local change. Each case scored as prose upstream."""

    def test_inlined_solidity_comments_do_not_score(self):
        clean = ste.lint(_PROSE)
        with_code = ste.lint(_PROSE + _SOLIDITY_COMMENTS)
        assert with_code["total"] == clean["total"], (
            "Solidity comment lines were counted as prose violations")

    def test_indented_code_block_does_not_score(self):
        indented = "\n    if (a) { revert(); }  // it is important to note this\n"
        assert ste.lint(_PROSE + indented)["total"] == ste.lint(_PROSE)["total"]

    def test_block_comment_does_not_score(self):
        block = "\n/* Additionally, we utilize a comprehensive approach. */\n"
        assert ste.lint(_PROSE + block)["total"] == ste.lint(_PROSE)["total"]

    def test_fenced_and_inline_code_still_stripped(self):
        """Upstream behaviour must survive the change."""
        fenced = "\n```solidity\nfunction f() { utilize(); }\n```\n"
        assert ste.lint(_PROSE + fenced)["total"] == ste.lint(_PROSE)["total"]
        assert ste.lint(_PROSE + "\nUse `utilize_this` here.\n")["total"] == \
            ste.lint(_PROSE)["total"]

    def test_code_does_not_inflate_the_paragraph_count(self):
        """The specific 73-of-127 failure: code read as long paragraphs."""
        with_code = ste.lint(_PROSE + _SOLIDITY_COMMENTS)
        assert with_code["violations"]["long_paragraph(>6s)"] == 0


class TestProseIsStillScored:
    """The fix must not blind the linter to real prose."""

    def test_real_violations_are_still_reported(self):
        text = ("It is important to note that the system was designed to "
                "facilitate a comprehensive and seamless experience; "
                "additionally, we utilize a robust approach.\n")
        v = ste.lint(text)["violations"]
        assert v["banned_word"] > 0
        assert v["marketing_adjective"] > 0
        assert v["semicolon"] > 0

    def test_a_clean_sentence_scores_zero(self):
        assert ste.lint("The guard compares an absolute balance.\n")["total"] == 0

    def test_prose_after_a_code_block_is_still_scored(self):
        """Stripping must not swallow the text that follows it."""
        text = _SOLIDITY_COMMENTS + "\nWe utilize a seamless approach.\n"
        v = ste.lint(text)["violations"]
        assert v["banned_word"] > 0 and v["marketing_adjective"] > 0


class TestCommentsLens:
    """The inverse of `strip_code`, for PoC comments.

    p8 inlines the PoC verbatim into the submission, so its comments are read by
    a triager. The default mode strips them, which left the one report-facing
    surface with no linter at all. Measured on a real PoC
    (`PoCB_PoolDesync.t.sol`): default mode sees 13 words, the comments lens
    sees 359.
    """

    _POC = (
        "// SPDX-License-Identifier: UNLICENSED\n"
        "pragma solidity 0.8.20;\n"
        "/// @notice We utilize a comprehensive approach to demonstrate the bug.\n"
        "contract E {\n"
        '    string url = "https://example.com/not-a-comment";\n'
        "    function t() public {  // Additionally, the guard is seamless.\n"
        "        target.call();\n"
        "    }\n"
        "}\n"
    )

    def test_comment_prose_is_scored(self):
        v = ste.lint(ste.extract_comments(self._POC))["violations"]
        assert v["banned_word"] > 0, "comment prose must be scored"
        assert v["marketing_adjective"] > 0

    def test_code_is_not_scored(self):
        text = ste.extract_comments(self._POC)
        assert "pragma solidity" not in text
        assert "target.call()" not in text

    def test_a_url_is_not_read_as_a_comment(self):
        """`https://` contains `//`. Counting it would score every link."""
        assert "example.com" not in ste.extract_comments(self._POC)

    def test_spdx_is_excluded(self):
        """Every Solidity file has one, so it is a fixed offset, not prose."""
        assert "UNLICENSED" not in ste.extract_comments(self._POC)

    def test_markdown_headings_are_not_comments(self):
        """`#` starts a heading in markdown and a comment in Python."""
        md = "# A Heading\n\nSome prose.\n"
        assert ste.extract_comments(md, hash_comments=False).strip() == ""
        assert "A Heading" in ste.extract_comments(md, hash_comments=True)

    def test_the_lens_finds_glyphs_the_default_mode_hides(self):
        """The reason this exists: a dash in a PoC comment ships to a triager."""
        poc = "contract E {\n    // The guard fires — the pool desyncs.\n}\n"
        assert ste.lint(poc)["violations"]["em_dash"] == 0
        assert ste.lint(ste.extract_comments(poc))["violations"]["em_dash"] == 1


class TestPossessivesAreNotContractions:
    """`'s` is possessive far more often than it is a contraction.

    The upstream pattern counted both, so across this repo's docs it reported
    308 contractions where only 14 were real — 95% of the signal was possessives
    like "the user's balance" and "Slither's IR". A metric that wrong drives
    edits that improve nothing.
    """

    def test_possessives_do_not_count(self):
        text = "The user's balance and Slither's IR and the protocol's policy.\n"
        assert ste.lint(text)["violations"]["contraction"] == 0

    def test_real_contractions_still_count(self):
        text = "It's broken and that's why we cannot ship.\n"
        assert ste.lint(text)["violations"]["contraction"] == 2

    def test_negations_and_verb_forms_still_count(self):
        text = "We can't, they aren't, you've, we'll, I'm.\n"
        assert ste.lint(text)["violations"]["contraction"] == 5

    def test_mixed_line_counts_only_the_contraction(self):
        text = "The protocol's own policy isn't enough.\n"
        assert ste.lint(text)["violations"]["contraction"] == 1


class TestAiTellsAreScored:
    """Upstream tracks the em dash as a marker worth 0 and leaves the rule opt-in.

    That is the gap: a score-driven pass cannot see the single most recognisable
    machine-writing signal. This copy opts into every optional rule and scores
    them, so `total` moves when a tell is present.
    """

    def test_em_dash_counts_toward_the_score(self):
        clean = ste.lint("The guard compares an absolute balance.\n")["total"]
        dashed = ste.lint("The guard compares — an absolute balance.\n")["total"]
        assert dashed > clean
        assert ste.lint("A — B — C\n")["violations"]["em_dash"] == 2

    def test_en_dash_as_punctuation_counts(self):
        """An en dash doing a dash's job counts. A numeric RANGE does not, and
        this test originally asserted the opposite: "40-60 percent" is correct
        typography, and counting it made every range look like slop."""
        assert ste.lint("The guard – an aside – holds.\n")["violations"]["em_dash"] == 2
        assert ste.lint("Range 40–60 percent.\n")["violations"]["em_dash"] == 0

    def test_filler_vocabulary_is_flagged(self):
        v = ste.lint("Let's dive in and delve into the ever-evolving landscape of it.\n")
        assert v["violations"]["ai_tell"] >= 3

    def test_empty_closers_are_flagged(self):
        assert ste.lint("In conclusion, we ship.\n")["violations"]["empty_closer"] == 1

    def test_not_just_but_is_flagged(self):
        assert ste.lint("It is not just fast, it is reliable.\n")["violations"]["not_just_but"] == 1

    def test_ordinary_technical_prose_stays_clean(self):
        """Zero false positives on real prose is the detector discipline."""
        text = ("The detector folds its findings into static-analysis.json. A missing "
                "binary no-ops with a skippedReason, so the phase keeps going.\n")
        assert ste.lint(text)["total"] == 0

    def test_en_dash_ranges_are_not_counted(self):
        """"#2044–#2051", "$25k–$100k", "10–20%" are correct typography.

        An en dash between two numbers or identifiers is a range, not an AI tell.
        Counting it made every money range and issue range look like slop.
        """
        text = "Issues #2044–#2051 and $25k–$100k over 10–20% of p0–p10.\n"
        assert ste.lint(text)["violations"]["em_dash"] == 0

    def test_en_dash_as_punctuation_still_counts(self):
        assert ste.lint("The guard – an aside – holds.\n")["violations"]["em_dash"] == 2

    def test_em_dash_inside_code_is_not_scored_but_is_still_reported(self):
        """Scored on the code-stripped text, like `arrow` and `middle_dot`.

        Scoring the raw text charged prose for a dash inside a fence, where an
        ASCII diagram or a shell comment is the author's to change, not the
        rewriter's. The raw count still reports as the slop marker, so a sweep
        can find those dashes without the score demanding they be edited.
        """
        text = "The guard holds.\n\n```bash\n# BEFORE — it crashes\nrun\n```\n"
        result = ste.lint(text)
        assert result["violations"]["em_dash"] == 0
        assert result["em_dash(slop-marker)"] == 1
        # Prose outside the fence is still scored.
        assert ste.lint("A — B\n" + text)["violations"]["em_dash"] == 1

    def test_arrows_are_scored(self):
        """`->` is a typographic shorthand, not English.

        "A -> B" reads as machine notation wherever a word would do: "A to B",
        "A writes B", "A, then B". All arrow glyphs count.
        """
        assert ste.lint("scoping → fingerprinting → triage\n")["violations"]["arrow"] == 2
        assert ste.lint("A ⇄ B, C ↔ D, E ⇒ F, G ← H\n")["violations"]["arrow"] == 4

    def test_arrows_inside_code_are_not_scored(self):
        """A pipeline diagram in a code fence or inline span is real notation."""
        assert ste.lint("Use `a → b` inline.\n")["violations"]["arrow"] == 0
        assert ste.lint("```\na → b\n```\n")["violations"]["arrow"] == 0

    def test_middle_dots_are_scored(self):
        """`·` is a typographic separator standing in for real punctuation."""
        assert ste.lint("Status: Accepted · Relates to: #1984\n")["violations"]["middle_dot"] == 1
        assert ste.lint("A · B · C\n")["violations"]["middle_dot"] == 2

    def test_middle_dots_inside_code_are_not_scored(self):
        assert ste.lint("Use `a · b` inline.\n")["violations"]["middle_dot"] == 0
