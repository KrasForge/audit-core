"""Phase 3 - Unicode source-safety pass (Trojan Source).

Two source-integrity exposures that no logic-level detector catches, because the
danger is in bytes a reviewer's screen does not show:

- bidirectional control characters (CVE-2021-42574, "Trojan Source"): an override
  such as U+202E reorders how a line renders versus how the compiler reads it, so
  a reviewer approves code that does something else. The published attack hides
  the character in a comment or string literal, so the whole file is scanned.
- invisible / zero-width characters: a zero-width space inside an identifier, a
  no-break space masquerading as a normal space, or a byte-order mark in the file
  body can hide code from a reader or from grep and forge confusable names.

Only the specific dangerous code points are flagged, so ordinary non-ASCII text
(an accented letter in a UI string) is left alone. Source-level pass, folds into
triage.
"""

from __future__ import annotations

from dataclasses import dataclass

# Bidirectional control characters (CVE-2021-42574). Essentially never
# legitimate in Solidity source, comments and strings included.
_BIDI = {
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0x061C: "ARABIC LETTER MARK",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
}

# Zero-width and other invisible characters that hide code or forge whitespace
# and identifiers. Discrete code points; contiguous smuggling blocks (variation
# selectors, the Tags block) are handled by ``_invisible_name`` below.
_INVISIBLE = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
    0x00A0: "NO-BREAK SPACE",
    0x2028: "LINE SEPARATOR",
    0x2029: "PARAGRAPH SEPARATOR",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    # Invisible math operators: render as nothing yet forge expressions.
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    # Hangul fillers: zero-width, confusable with / padding of identifiers.
    0x115F: "HANGUL CHOSEONG FILLER",
    0x1160: "HANGUL JUNGSEONG FILLER",
    0x3164: "HANGUL FILLER",
}

def _invisible_name(cp: int) -> str | None:
    """Name of a dangerous invisible code point, or ``None`` if it is safe.

    Handles the discrete ``_INVISIBLE`` points plus two contiguous smuggling
    blocks: the variation selectors (U+FE00-FE0F, an invisible glyph variant on
    the prior char) and the Tags block (U+E0000-E007F, invisible ASCII-tag
    smuggling).
    """
    name = _INVISIBLE.get(cp)
    if name is not None:
        return name
    if 0xFE00 <= cp <= 0xFE0F:
        return f"VARIATION SELECTOR-{cp - 0xFE00 + 1}"
    if 0xE0000 <= cp <= 0xE007F:
        if 0xE0020 <= cp <= 0xE007E:  # tag mirror of a printable ASCII char
            return f"TAG {chr(cp - 0xE0000)!r} (ASCII smuggling)"
        return "TAG (ASCII smuggling)"
    return None


@dataclass(frozen=True)
class UnicodeIssue:
    """A dangerous Unicode character in source."""

    shape: str      # bidi-control-character | invisible-character
    file: str
    line: int
    column: int
    codepoint: int
    name: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "codepoint": f"U+{self.codepoint:04X}",
            "name": self.name,
        }


def _pos(text: str, idx: int) -> tuple[int, int]:
    """1-based (line, column) of ``text[idx]``."""
    nl = text.rfind("\n", 0, idx)
    line = text.count("\n", 0, idx) + 1
    return line, idx - nl


def find_unicode_issues(sources: list[tuple[str, str]]) -> list[UnicodeIssue]:
    """Flag bidirectional-control and invisible characters in source."""
    issues: list[UnicodeIssue] = []
    for path, text in sources:
        for idx, ch in enumerate(text):
            cp = ord(ch)
            if cp < 0x80:
                continue  # plain ASCII, the overwhelming majority
            if cp == 0xFEFF and idx == 0:
                continue  # a leading byte-order mark is legitimate
            if cp in _BIDI:
                line, col = _pos(text, idx)
                issues.append(UnicodeIssue(
                    "bidi-control-character", path, line, col, cp, _BIDI[cp]))
            else:
                name = _invisible_name(cp)
                if name is not None:
                    line, col = _pos(text, idx)
                    issues.append(UnicodeIssue(
                        "invisible-character", path, line, col, cp, name))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "unicode-safety"
_META = {
    "bidi-control-character": ("high", "high"),
    "invisible-character": ("medium", "medium"),
}
_RATIONALE = {
    "bidi-control-character": "bidirectional control character (Trojan Source, "
    "CVE-2021-42574); it reorders how the line renders versus how the compiler "
    "reads it, hiding logic from review, remove it",
    "invisible-character": "invisible / zero-width character; it hides code from "
    "a reader and from grep or forges a confusable identifier or whitespace, "
    "remove it",
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_unicode_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        detail = f"{_RATIONALE[issue.shape]} ({issue.to_dict()['codepoint']} " \
                 f"{issue.name}, column {issue.column})"
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {detail}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="unicode-scan", command="audit-core unicode-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
