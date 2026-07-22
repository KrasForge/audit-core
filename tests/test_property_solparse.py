"""Property-based tests for the pure detector-core invariants (#2049).

The pure helpers carry *stated* invariants that golden cases only spot-check.
`_solparse.strip_noncode` documents that "the result is the same length as src
and every byte offset (and hence every line_of / splitlines index) is unchanged"
— a metamorphic property, and the module itself calls line-number drift "a
correctness hazard, not just noise." Hypothesis exercises these over arbitrary
input (Unicode, unterminated comments/strings, offset math) that golden tests
miss.
"""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from audit_core.phases.p3_automated_triage._solparse import line_of, strip_noncode
from audit_core.phases.p3_automated_triage.reentrancy_pass import ReentrancyKind
from audit_core.phases.p3_automated_triage.rounding_scan import (
    Credits,
    Direction,
    Op,
    find_rounding_sites,
)

# Source-ish text: arbitrary unicode plus the characters that drive the lexer
# (quotes, slashes, stars, backslashes, newlines) so unterminated comments and
# string literals are generated too.
_SRC = st.text(
    alphabet=st.one_of(
        st.characters(),
        st.sampled_from(list('/*"\'\\\n\t xIVault();=+-1.0')),
    ),
    max_size=400,
)


class TestStripNoncodeInvariants:
    @given(_SRC)
    def test_length_preserved(self, src):
        assert len(strip_noncode(src)) == len(src)

    @given(_SRC)
    def test_length_preserved_strings_kept(self, src):
        # The strings=False branch (used by encoding_scan) preserves length too.
        assert len(strip_noncode(src, strings=False)) == len(src)

    @given(_SRC)
    def test_newline_positions_unchanged(self, src):
        out = strip_noncode(src)
        assert [i for i, c in enumerate(src) if c == "\n"] == [
            i for i, c in enumerate(out) if c == "\n"
        ]

    @given(_SRC)
    def test_newline_count_unchanged(self, src):
        # The stated invariant is about '\n' offsets (what line_of counts), so
        # the '\n' count is preserved. (Python's splitlines() additionally splits
        # on exotic separators like \x1e, which real Solidity source never has.)
        assert strip_noncode(src).count("\n") == src.count("\n")

    @given(_SRC)
    def test_blanked_spans_only_replace_with_spaces(self, src):
        # Where a char changed, the original was code punctuation and the new
        # char is a space — never a different visible character.
        out = strip_noncode(src)
        for a, b in zip(src, out, strict=True):
            if a != b:
                assert b == " "


class TestLineOf:
    @given(_SRC, st.integers(min_value=-500, max_value=900))
    def test_agrees_with_manual_count(self, text, pos):
        assert line_of(text, pos) == text[:pos].count("\n") + 1

    @given(_SRC)
    def test_line_of_zero_is_one(self, text):
        assert line_of(text, 0) == 1


class TestADTRoundTrips:
    @given(st.sampled_from(list(Op) + list(Direction) + list(Credits) + list(ReentrancyKind)))
    def test_enum_value_round_trip(self, member):
        cls = type(member)
        assert cls(member.value) is member
        assert cls(member.value).value == member.value


class TestRoundingMetamorphic:
    """A semantics-preserving edit must not change findings; a
    semantics-changing edit must."""

    @given(st.text(alphabet=st.sampled_from(list("abcdefg")), min_size=1, max_size=6))
    def test_commenting_out_removes_the_finding(self, var):
        live = f"function f() public {{ x = {var} / 2; }}"
        commented = f"function f() public {{ // x = {var} / 2;\n }}"
        assert find_rounding_sites(live), "a live division should be detected"
        # The identical division inside a comment is stripped → no finding.
        assert not find_rounding_sites(commented)

    @given(st.text(alphabet=st.sampled_from(list("abcdefg")), min_size=1, max_size=6))
    def test_trailing_comment_preserves_the_finding(self, var):
        bare = f"function f() public {{ x = {var} / 2; }}"
        with_comment = f"function f() public {{ x = {var} / 2; // note\n }}"
        assert len(find_rounding_sites(bare)) == len(find_rounding_sites(with_comment))
