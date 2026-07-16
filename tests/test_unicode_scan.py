"""Tests for the Phase 3 Unicode source-safety pass (Trojan Source, #1907).

The detector deliberately scans *raw* text (the danger lives in comments and
string literals). Every dangerous code point below is built with ``chr(0x....)``
rather than embedded literally, so this test file stays pure ASCII and the exact
code point under test is unambiguous.

The #1907 fix widens the invisible / smuggling coverage: the Unicode Tags block
(U+E0000-E007F), variation selectors (U+FE00-FE0F), invisible math operators
(U+2061-U+2064) and the Hangul fillers (U+115F/U+1160/U+3164).
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.phases.p3_automated_triage.unicode_scan import (
    _invisible_name,
    find_unicode_issues,
    fold_into_static_analysis,
    scan_findings,
)


def _issues(src: str):
    return find_unicode_issues([("C.sol", src)])


# -- #1907: newly covered smuggling code points -------------------------------

def test_invisible_math_operators_flagged():
    """U+2061-U+2064 render as nothing but forge expressions -- each is flagged."""
    src = ("uint x = a" + chr(0x2061) + "b" + chr(0x2062) + "c"
           + chr(0x2063) + "d" + chr(0x2064) + "e;")
    issues = _issues(src)
    assert {i.codepoint for i in issues} == {0x2061, 0x2062, 0x2063, 0x2064}
    assert {i.shape for i in issues} == {"invisible-character"}
    names = {i.codepoint: i.name for i in issues}
    assert names[0x2062] == "INVISIBLE TIMES"
    assert names[0x2064] == "INVISIBLE PLUS"


def test_hangul_fillers_flagged():
    """The zero-width Hangul fillers U+115F/U+1160/U+3164 are flagged."""
    src = "// name" + chr(0x115F) + chr(0x1160) + " pad " + chr(0x3164) + " here"
    issues = _issues(src)
    assert {i.codepoint for i in issues} == {0x115F, 0x1160, 0x3164}
    assert {i.shape for i in issues} == {"invisible-character"}
    assert {i.codepoint: i.name for i in issues}[0x3164] == "HANGUL FILLER"


def test_variation_selectors_flagged_with_index_name():
    """The VS1-VS16 block (U+FE00-FE0F) is flagged, named by 1-based index."""
    lo = _issues("x" + chr(0xFE00))
    hi = _issues("x" + chr(0xFE0F))
    assert lo[0].shape == "invisible-character"
    assert lo[0].codepoint == 0xFE00 and lo[0].name == "VARIATION SELECTOR-1"
    assert hi[0].codepoint == 0xFE0F and hi[0].name == "VARIATION SELECTOR-16"


def test_tag_block_flagged_including_astral_points():
    """The astral Tags block (U+E0000-E007F, ASCII smuggling) is flagged, and a
    tag character mirrors its printable ASCII char in the reported name."""
    # E0041 is the tag mirror of 'A'; E0000 (base) and E007F (CANCEL TAG) are the
    # block bounds without a printable-ASCII mirror.
    src = "run" + chr(0xE0041) + chr(0xE0000) + chr(0xE007F) + "()"
    issues = _issues(src)
    by_cp = {i.codepoint: i for i in issues}
    assert set(by_cp) == {0xE0041, 0xE0000, 0xE007F}
    assert all(i.shape == "invisible-character" for i in issues)
    assert by_cp[0xE0041].name == "TAG 'A' (ASCII smuggling)"
    assert by_cp[0xE0000].name == "TAG (ASCII smuggling)"
    # astral code point renders correctly in the dict form
    assert by_cp[0xE0041].to_dict()["codepoint"] == "U+E0041"


def test_range_boundaries_do_not_over_flag():
    """Characters just outside each new range are ordinary and stay quiet."""
    # U+FDFF (below VS block), U+FE10 (presentation-form comma, above VS block),
    # U+2065 (unassigned, above the math operators), U+E0080 (above Tags block).
    src = chr(0xFDFF) + chr(0xFE10) + chr(0x2065) + chr(0xE0080)
    assert _issues(src) == []


# -- regression: existing behaviour preserved ---------------------------------

def test_bidi_control_still_flagged():
    issues = _issues("a" + chr(0x202E) + "b")
    assert len(issues) == 1
    assert issues[0].shape == "bidi-control-character"
    assert issues[0].codepoint == 0x202E


def test_ordinary_non_ascii_left_alone():
    """An accented letter in a UI string is not a smuggling character."""
    assert _issues('string s = "caf' + chr(0xE9) + '";') == []


def test_leading_bom_exempt_but_later_bom_flagged():
    """A leading BOM is legitimate; a BOM in the file body is not."""
    assert _issues(chr(0xFEFF) + "contract C {}") == []
    body = _issues("contract C {}" + chr(0xFEFF))
    assert len(body) == 1 and body[0].codepoint == 0xFEFF


def test_position_math_reports_line_and_column():
    """The (line, column) of a flagged character is 1-based and correct."""
    # zero-width space (U+200B) sits at column 4 of line 2 ("  x<zwsp>").
    issues = _issues("line1\n  x" + chr(0x200B) + " y")
    assert len(issues) == 1
    assert (issues[0].line, issues[0].column) == (2, 4)


# -- helper + finding wiring --------------------------------------------------

def test_invisible_name_helper():
    assert _invisible_name(0x200B) == "ZERO WIDTH SPACE"      # discrete (existing)
    assert _invisible_name(0x2061) == "FUNCTION APPLICATION"  # discrete (new)
    assert _invisible_name(0xFE05) == "VARIATION SELECTOR-6"  # range
    assert _invisible_name(0xE0062) == "TAG 'b' (ASCII smuggling)"  # range mirror
    assert _invisible_name(0x0041) is None                   # plain 'A' is safe
    assert _invisible_name(0x00E9) is None                   # accented letter safe


def test_scan_findings_severity_and_description():
    # one bidi (high) + one tag (invisible/medium)
    src = "a" + chr(0x202E) + "b c" + chr(0xE0041) + "d"
    findings = scan_findings([("Bad.sol", src)])
    by_det = {f.detector: f for f in findings}
    assert by_det["bidi-control-character"].severity == "high"
    inv = by_det["invisible-character"]
    assert inv.severity == "medium" and inv.confidence == "medium"
    assert inv.description.startswith("[unicode-safety] ")
    assert "U+E0041" in inv.description


def test_fold_into_static_analysis_appends_run():
    findings = scan_findings([("Bad.sol", "a" + chr(0x202E) + "b")])
    data = fold_into_static_analysis(None, findings)
    run = next(r for r in data["runs"] if r["tool"] == "unicode-scan")
    assert any(f["detector"] == "bidi-control-character" for f in run["findings"])


# -- CLI / MCP wiring (mirrors code_hygiene) ----------------------------------

def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    # a bidi override hidden in a comment -- the canonical Trojan-Source shape
    (repo / "src" / "Bad.sol").write_text(
        "contract C {\n    // safe" + chr(0x202E) + " } evil\n}\n",
        encoding="utf-8")
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    from audit_core.cli import main

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "unicode-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "unicode-scan")
    detectors = {f["detector"] for f in run["findings"]}
    assert "bidi-control-character" in detectors


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import unicode_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(unicode_scan(str(repo), str(out)))
    assert any(r["tool"] == "unicode-scan" for r in payload["runs"])
