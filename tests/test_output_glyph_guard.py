"""audit-core must not *emit* the AI-tell glyphs.

The doc sweep (#3342, #3344) took the em dash, arrow and middle dot to zero
across ``docs/``. That fixed what we write *about* audit-core and changed
nothing about what audit-core *writes*: report headings, ``skippedReason`` and
degradation strings, rendered markdown tables. Those go to the client, so a
clean doc set shipping a machine-written report is the wrong way round.

This guard exists because the glyphs demonstrably come back on their own. While
the docs branch was open, 47 commits landed on main and brought three fresh em
dashes with them. A one-time sweep does not hold.

Docstrings and ``#`` comments are deliberately NOT checked: audit-core's
comments carry the causal narrative that ``SKILL.md`` protects absolutely.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_CHECKER = _ROOT / "scripts" / "check_output_glyphs.py"


def _load():
    spec = importlib.util.spec_from_file_location("check_output_glyphs", _CHECKER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_output_glyphs"] = module
    spec.loader.exec_module(module)
    return module


checker = _load()


class TestEmittedStringsAreClean:
    def test_no_ai_tell_glyph_in_any_emitted_string(self):
        findings = checker.scan(_ROOT / "src")
        if findings:
            shown = "\n".join(
                f"  {p.relative_to(_ROOT)}:{line}: {value[:80]!r}"
                for p, line, value in findings[:25]
            )
            more = "" if len(findings) <= 25 else f"\n  ... and {len(findings) - 25} more"
            pytest.fail(
                f"{len(findings)} emitted string(s) carry an AI-tell glyph "
                f"(em dash, en dash, arrow, middle dot).\n"
                f"These go into reports and degradation messages that clients read.\n"
                f"{shown}{more}\n\n"
                f"Fix the string. Add to ALLOWED in {_CHECKER.name} only when the "
                f"glyph is genuinely data (a regex class, an artifact key)."
            )


class TestTheGuardActuallyDetects:
    """A guard that cannot fail is not a guard."""

    def test_an_emitted_glyph_is_caught(self, tmp_path):
        (tmp_path / "m.py").write_text('def f():\n    return "a — b"\n')
        assert len(checker.scan(tmp_path)) == 1

    def test_an_arrow_and_a_middle_dot_are_caught(self, tmp_path):
        (tmp_path / "m.py").write_text('X = ["a → b", "c · d"]\n')
        assert len(checker.scan(tmp_path)) == 2

    def test_an_fstring_part_is_caught(self, tmp_path):
        (tmp_path / "m.py").write_text('def f(r):\n    return f"done — {r}"\n')
        assert len(checker.scan(tmp_path)) == 1


class TestProtectedSurfacesAreNotChecked:
    """The exemptions are the whole reason this is safe to enforce."""

    def test_docstrings_are_exempt(self, tmp_path):
        (tmp_path / "m.py").write_text(
            '"""Module — this used to X, which hid Y, so now W (#1234)."""\n'
            "def f():\n"
            '    """Helper — the causal narrative lives here."""\n'
            "    return 1\n"
        )
        assert checker.scan(tmp_path) == []

    def test_hash_comments_are_exempt(self, tmp_path):
        (tmp_path / "m.py").write_text("# a comment — with a dash\nX = 1\n")
        assert checker.scan(tmp_path) == []

    def test_class_docstrings_are_exempt(self, tmp_path):
        (tmp_path / "m.py").write_text('class C:\n    """Doc — dash."""\n')
        assert checker.scan(tmp_path) == []


class TestDataGlyphsAreAllowListed:
    """A glyph that is parsed, not printed, must not be rewritten.

    The docs sweep learned this on 48 table cells where a lone dash meant
    "absent". There the answer was to write the word. Here the glyph is inside
    a regex or an artifact key, so there is no word to write and the site is
    allow-listed with its reason instead.
    """

    def test_every_allow_list_entry_still_exists(self):
        """An allow-list entry that no longer matches is stale, and hides drift."""
        for (suffix, literal), reason in checker.ALLOWED.items():
            matches = [
                p for p in (_ROOT / "src").rglob("*.py")
                if p.as_posix().endswith(suffix) and literal in p.read_text()
            ]
            assert matches, (
                f"Stale allow-list entry: no file ending {suffix!r} still contains "
                f"{literal!r} (reason given: {reason}). Remove the entry."
            )

    def test_every_allow_list_entry_has_a_reason(self):
        for key, reason in checker.ALLOWED.items():
            assert reason.strip(), f"{key} is allow-listed with no reason"
