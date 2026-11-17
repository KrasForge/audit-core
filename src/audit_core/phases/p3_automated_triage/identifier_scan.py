"""Phase 3 - Identifier and name-safety pass.

Two ways a name deceives the reader:

- a function or constructor parameter that shadows a state variable. The
  parameter wins name resolution inside the body, so ``owner = owner`` assigns
  the parameter to itself and the storage slot never changes. Solidity warns on
  this, so it is a low-confidence prompt for code where the warning was ignored.
- a token that carries a homoglyph: a non-Latin code point that renders as a
  Latin letter (a Cyrillic ``a`` that looks Latin, a fullwidth ``\uff21``, ...). Since
  Solidity identifiers are ASCII, the surface is mostly string literals and
  comments, where such a code point can forge a role string or mislead review.
  A token is only flagged when *every* non-ASCII letter it holds is a Latin
  lookalike \u2014 a fully substituted forgery such as an all-Cyrillic ``\u0440\u0430y\u043eut`` is
  caught, while genuine foreign text or maths notation (``\u03b2value``, ``\u03c3x``) is
  not.

Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import blank_member_bodies, brace_end, strip_noncode
from ._solparse import line_of as _line_of

# A state variable: an identifier that immediately follows a visibility keyword
# (with optional constant / immutable) and ends the declaration. Function
# declarations do not match because a name is followed by ``(`` or ``{``, not
# ``=`` / ``;``.
_STATE_VAR_RE = re.compile(
    r"\b(?:public|private|internal)\s+"
    r"(?:constant\s+|immutable\s+)?(\w+)\s*[;=]")
# A function or constructor header, up to and including the opening ``(`` of its
# parameter list. The list itself is walked with a balanced-paren scan (see
# ``_matching_paren``) rather than captured here, so a function-type parameter's
# own parentheses do not truncate it.
_FUNC_RE = re.compile(r"\b(?:function\s+\w+|constructor)\s*\(")
# A run of letters from any script that carries a Latin lookalike: ASCII Latin,
# Greek, Cyrillic (+ supplement), Armenian, Cherokee and the fullwidth Latin
# forms. The blocks are wide so a fully substituted token is captured whole; the
# per-code-point confusables table below decides what is actually flagged.
_WORD_RE = re.compile(
    "[A-Za-z"
    "\u0370-\u03ff"                 # Greek and Coptic
    "\u0400-\u052f"                 # Cyrillic + Cyrillic Supplement
    "\u0531-\u0587"                 # Armenian
    "\u13a0-\u13fd"                 # Cherokee
    "\uff21-\uff3a\uff41-\uff5a"    # Fullwidth Latin letters
    "]{2,}")


def _build_confusables() -> dict[str, str]:
    """Map each supported non-Latin code point to the Latin letter it mimics.

    A curated Latin-lookalike table rather than a whole-script rule: Cyrillic /
    Greek letters that are visually distinct from every Latin letter (the Greek
    maths staples ``\u03b2`` / ``\u03c3`` / ``\u03b3`` ...) are deliberately absent so they are
    never mistaken for a forgery.
    """
    table: dict[str, str] = {}
    # Cyrillic letters that render as a Latin letter.
    table.update({
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
        "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0455": "s",
        "\u0456": "i", "\u0458": "j", "\u043a": "k", "\u043c": "m",
        "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
        "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
        "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
        "\u0421": "C", "\u0422": "T", "\u0423": "Y", "\u0425": "X",
        "\u0405": "S", "\u0406": "I", "\u0408": "J",
    })
    # Greek: the capital homoglyphs plus lowercase omicron. Distinct Greek used
    # as maths notation (beta, sigma, ...) is intentionally excluded.
    table.update({
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
        "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
        "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
        "\u03a5": "Y", "\u03a7": "X", "\u03bf": "o",
    })
    # Armenian small letters that resemble a Latin letter.
    table.update({
        "\u0585": "o", "\u0578": "n", "\u057d": "u", "\u0570": "h",
    })
    # Cherokee letters that resemble a Latin capital.
    table.update({
        "\u13aa": "A", "\u13f4": "B", "\u13a1": "R", "\u13de": "L",
    })
    # Fullwidth Latin letters (U+FF21.. / U+FF41..) map one-to-one onto ASCII.
    for i in range(26):
        table[chr(0xff21 + i)] = chr(ord("A") + i)
        table[chr(0xff41 + i)] = chr(ord("a") + i)
    return table


# Non-Latin code points that render as a Latin letter, keyed to that letter.
_CONFUSABLES = _build_confusables()


@dataclass(frozen=True)
class IdentifierIssue:
    """A shadowed or confusable name."""

    shape: str      # state-variable-shadowing | confusable-homoglyph
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


def _param_name(param: str) -> str | None:
    """The declared name of a single parameter, or None if it has none."""
    names = re.findall(r"[A-Za-z_]\w*", param)
    return names[-1] if names else None


_CONTRACT_HDR_RE = re.compile(
    r"\b(?:contract|library|interface)\s+([A-Za-z_]\w*)([^{;]*)\{")


def _contract_state_vars(
    code: str,
) -> list[tuple[int, int, str, tuple[str, ...], set[str]]]:
    """``(start, end, name, bases, state_vars)`` per contract in *code*."""
    out = []
    for m in _CONTRACT_HDR_RE.finditer(code):
        brace = m.end() - 1
        end = brace_end(code, brace)
        bases: tuple[str, ...] = ()
        heritage = re.search(r"\bis\b(.*)", m.group(2), re.DOTALL)
        if heritage:
            bases = tuple(re.findall(r"([A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*(?:,|$)",
                                     heritage.group(1).strip()))
        own = set(_STATE_VAR_RE.findall(blank_member_bodies(code[brace:end + 1])))
        out.append((m.start(), end, m.group(1), bases, own))
    return out


def _vars_in_scope(
    spans: list[tuple[int, int, str, tuple[str, ...], set[str]]], pos: int,
) -> set[str]:
    enclosing = [sp for sp in spans if sp[0] <= pos <= sp[1]]
    if not enclosing:
        return set()      # a free function: no contract state to shadow
    by_name = {sp[2]: sp for sp in spans}
    seen: set[str] = set()
    out: set[str] = set()
    stack = [max(enclosing, key=lambda sp: sp[0])[2]]
    while stack:
        name = stack.pop()
        if name in seen or name not in by_name:
            continue
        seen.add(name)
        out |= by_name[name][4]
        stack.extend(by_name[name][3])
    return out


def _matching_paren(text: str, open_idx: int) -> int:
    """Index of the ``)`` matching the ``(`` at *open_idx*.

    Returns ``len(text)`` when the parenthesis is never closed (unterminated /
    non-compiling input), so the caller degrades to "the rest of the source"
    rather than crashing.
    """
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def _split_top_level(params: str) -> list[str]:
    """Split a parameter list on the commas that separate parameters.

    Commas nested inside a parameter's own brackets — a function-type
    parameter's ``(uint a, uint b)`` signature, an array size expression — are at
    depth > 0 and do not split, so each returned span is one whole parameter.
    """
    parts: list[str] = []
    depth = 0
    start = 0
    for i, c in enumerate(params):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(params[start:i])
            start = i + 1
    parts.append(params[start:])
    return parts


def _homoglyph_of(word: str) -> str | None:
    """The first Latin-lookalike code point in *word*, or None.

    Only returns a value when *every* non-ASCII letter in *word* is a Latin
    lookalike from ``_CONFUSABLES`` — i.e. the token is a plausible forgery of an
    ASCII word (an all-Cyrillic ``раyоut``, a fullwidth ``ＡＤＭＩＮ``). A token that
    also carries a genuinely foreign letter (real Cyrillic prose, a Greek maths
    symbol such as ``β`` / ``σ``) renders visibly non-Latin and is left alone.
    """
    first: str | None = None
    for c in word:
        if c.isascii():
            continue
        if c not in _CONFUSABLES:
            return None  # a genuinely foreign letter — not a forgery
        if first is None:
            first = c
    return first


def find_identifier_issues(
    sources: list[tuple[str, str]],
) -> list[IdentifierIssue]:
    """Flag parameters shadowing state variables and homoglyph tokens."""
    issues: list[IdentifierIssue] = []
    for path, raw in sources:
        # The shadowing pass reads *code only*. Run over the raw text, a
        # commented-out ``// uint256 public fee;`` fabricated a state variable and
        # a ``function pay(uint256 amount)`` quoted in NatSpec or in a selector
        # string fabricated a whole function header, so a clean contract reported
        # shadowing that does not exist (#2577). strip_noncode blanks each
        # comment / string span to spaces of the same length, so offsets — and
        # hence every ``_line_of`` result and the raw-source snippet below — are
        # unchanged. The homoglyph pass below stays on the raw text: comments and
        # string literals are deliberately its surface.
        code = strip_noncode(raw)
        spans = _contract_state_vars(code)
        file_vars = set(_STATE_VAR_RE.findall(code))

        for m in _FUNC_RE.finditer(code):
            line = _line_of(code, m.start())
            open_idx = m.end() - 1
            close_idx = _matching_paren(code, open_idx)
            # A bodiless declaration (an interface or abstract function) has no
            # body in which a parameter could hide a store, so it can shadow
            # nothing.
            brace = code.find("{", close_idx)
            semi = code.find(";", close_idx)
            if brace == -1 or (semi != -1 and semi < brace):
                continue
            # The state variables in scope are the enclosing contract's (plus the
            # bases it names in the same file), not the file's. A single set per
            # file made `onFlashLoan(address token, ...)` in a borrower "shadow"
            # the `token` of an unrelated vault declared above it. A snippet with
            # no contract keyword keeps the file-wide set.
            state_vars = _vars_in_scope(spans, m.start()) if spans else file_vars
            snippet = raw[m.start():min(close_idx + 1, len(raw))].strip()[:120]
            for param in _split_top_level(code[open_idx + 1:close_idx]):
                name = _param_name(param)
                if name and name in state_vars:
                    issues.append(IdentifierIssue(
                        "state-variable-shadowing", path, line, snippet,
                        f"parameter '{name}' shadows a state variable; an "
                        "assignment inside the body updates the parameter, not "
                        "storage, rename the parameter"))

        for m in _WORD_RE.finditer(raw):
            word = m.group(0)
            bad = _homoglyph_of(word)
            if bad is not None:
                issues.append(IdentifierIssue(
                    "confusable-homoglyph", path, _line_of(raw, m.start()),
                    word,
                    f"token contains '{bad}' (U+{ord(bad):04X}), a non-Latin "
                    f"code point that renders as Latin '{_CONFUSABLES[bad]}'; a "
                    "homoglyph can forge a role string or mislead review, use "
                    "ASCII"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "identifier-safety"
_META = {
    "state-variable-shadowing": ("medium", "low"),
    "confusable-homoglyph": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_identifier_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "low"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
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
        tool="identifier-scan", command="audit-core identifier-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
