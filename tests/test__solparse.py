"""Regression tests for EOF-tolerant span stripping in ``_solparse`` (#1855).

An **unterminated** block comment or string literal that runs to end-of-input
used to survive into the "stripped" output as apparent live code, because the
span regex required a closing delimiter (``*/`` / ``"`` / ``'``). On partial /
non-compiling input (e.g. a diff hunk) that leaked comment/string text to every
one of the ~20 downstream ``*_scan`` detectors. These tests exercise the EOF
tail and pin the length-preserving contract for the unterminated case; the
well-formed cases are covered by ``tests/test_solparse.py``.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage._solparse import (
    line_of,
    strip_noncode,
)


def test_unterminated_block_comment_at_eof_blanked():
    # The finding's example: a block comment left open at end of input.
    src = "contract C { uint x; /* TODO fix"
    out = strip_noncode(src)
    assert "TODO" not in out
    assert "fix" not in out
    assert "contract C { uint x; " in out
    # zero-width EOF anchor => same length, offsets unchanged.
    assert len(out) == len(src)


def test_unterminated_block_comment_hides_detector_token():
    # A code-like token inside an unterminated comment must not reach the
    # stripped output a downstream detector scans.
    src = "uint x;\n/* delete balances; selfdestruct(a)"
    out = strip_noncode(src)
    assert "selfdestruct" not in out
    assert "delete" not in out
    assert out.splitlines()[0] == "uint x;"
    assert len(out) == len(src)


def test_unterminated_block_comment_multiline_preserves_line_numbers():
    src = "line1\n/* open\ncode-ish delete foo;\nselfdestruct"
    out = strip_noncode(src)
    assert "delete" not in out
    assert "selfdestruct" not in out
    assert out.splitlines()[0] == "line1"
    assert len(out) == len(src)
    assert len(out.splitlines()) == len(src.splitlines())
    for pos in (0, 6, len(src) - 1):
        assert line_of(out, pos) == line_of(src, pos)


def test_unterminated_block_comment_with_trailing_newline():
    # ``$`` (no MULTILINE) matches just before the final newline; the newline
    # itself stays, keeping length and line count intact.
    src = "a;\n/* dangling\n"
    out = strip_noncode(src)
    assert "dangling" not in out
    assert len(out) == len(src)
    assert out.endswith("\n")
    assert out.splitlines()[0] == "a;"


def test_unterminated_double_quoted_string_at_eof_blanked():
    src = 'bytes memory s = "oops selfdestruct(a)'
    out = strip_noncode(src)
    assert "selfdestruct" not in out
    assert "oops" not in out
    assert out.startswith("bytes memory s = ")
    assert len(out) == len(src)


def test_unterminated_single_quoted_string_at_eof_blanked():
    src = "bytes1 c = 'x delete y"
    out = strip_noncode(src)
    assert "delete" not in out
    assert out.startswith("bytes1 c = ")
    assert len(out) == len(src)


def test_bare_slash_star_at_eof_blanked():
    src = "x;/*"
    out = strip_noncode(src)
    assert out == "x;  "  # both '/*' chars blanked, length preserved
    assert len(out) == len(src)


def test_eof_string_kept_when_strings_disabled():
    # strings=False must still return the (unterminated) literal verbatim, and
    # length is preserved either way.
    src = 'keccak256("Mail(address from'
    out = strip_noncode(src, strings=False)
    assert '"Mail(address from' in out
    assert len(out) == len(src)


def test_wellformed_span_still_prefers_real_closer():
    # Regression guard: the EOF alternative is second, so a proper closer wins
    # and downstream code after a closed comment/string is untouched.
    src = "/* a */ selfdestruct;"
    out = strip_noncode(src)
    assert out == "        selfdestruct;"
    assert "selfdestruct;" in out


def test_unterminated_string_before_newline_unchanged():
    # A string that hits a raw newline (not EOF) is a lexer error in Solidity;
    # behavior is unchanged from before the fix — the open quote is not blanked.
    src = 's = "oops\nuint x;'
    out = strip_noncode(src)
    assert out == src


def test_length_preserved_across_mixed_unterminated_tail():
    src = 'aaa // note\nbbb /* open selfdestruct'
    out = strip_noncode(src)
    assert "note" not in out
    assert "selfdestruct" not in out
    assert len(out) == len(src)
    for pos in (0, 5, len(src) - 1):
        assert line_of(out, pos) == line_of(src, pos)
