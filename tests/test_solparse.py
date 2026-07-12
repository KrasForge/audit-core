"""Unit tests for the shared source-stripping helpers (#1680)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage._solparse import (
    line_of,
    strip_noncode,
)


def test_line_comment_blanked():
    src = "uint x = 1; // uint128(y) note\nuint z = 2;"
    out = strip_noncode(src)
    assert "uint128" not in out
    assert "uint x = 1;" in out
    assert "uint z = 2;" in out


def test_block_comment_single_line_blanked():
    out = strip_noncode("a /* delete foo; */ b")
    assert "delete" not in out
    assert out == "a                   b"


def test_multiline_block_comment_preserves_line_numbers():
    src = "line1\n/* a\nb\nc */\ndelete foo;"
    out = strip_noncode(src)
    # The block comment body is gone...
    assert "a" not in out.splitlines()[1]
    assert "b" not in out.splitlines()[2]
    # ...but every newline is kept, so live code stays on its original line.
    assert out.splitlines()[0] == "line1"
    assert out.splitlines()[4] == "delete foo;"
    assert len(out.splitlines()) == len(src.splitlines())


def test_string_literal_with_code_like_text_blanked():
    src = 'require(ok, "address(this).balance == x");'
    out = strip_noncode(src)
    assert "address(this).balance" not in out
    assert out.startswith("require(ok, ")


def test_escaped_quote_does_not_end_string_early():
    # The escaped quote must not terminate the literal, so the trailing `uint8(y)`
    # after the string is still stripped as part of it.
    src = r'string s = "a\"b uint8(y)"; uint8(z);'
    out = strip_noncode(src)
    assert "uint8(y)" not in out
    assert "uint8(z);" in out  # real code after the literal survives


def test_strings_kept_when_disabled():
    src = 'x = keccak256("Mail(address from)"); // note'
    out = strip_noncode(src, strings=False)
    assert '"Mail(address from)"' in out  # string preserved
    assert "note" not in out              # comment still blanked


def test_double_slash_inside_string_is_not_a_comment():
    src = 'string url = "http://x.io/y"; uint128(v);'
    # With strings kept, the `//` inside the URL must not start a comment and eat
    # the real `uint128(v)` after it.
    out = strip_noncode(src, strings=False)
    assert "uint128(v);" in out


def test_length_and_line_offsets_preserved():
    src = "aaa // bbb\nccc /* d\ne */ fff"
    out = strip_noncode(src)
    assert len(out) == len(src)
    for pos in (0, 5, len(src) - 1):
        assert line_of(out, pos) == line_of(src, pos)


def test_live_code_untouched():
    src = "uint128 x = uint128(amount);\ndelete balances;"
    assert strip_noncode(src) == src
