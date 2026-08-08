"""Shared source-text parsing helpers for the Phase 3 triage scanners.

Small, pure helpers that were copy-pasted byte-for-byte across dozens of the
``*_scan`` modules. Centralising them keeps the line-number math identical
everywhere — drift between copies silently shifts reported finding locations,
which is a correctness hazard, not just noise.
"""

from __future__ import annotations

import re


def line_of(text: str, pos: int) -> int:
    """1-based line number of byte offset *pos* within *text*."""
    return text.count("\n", 0, pos) + 1


# A single left-to-right pass over the non-code lexical spans of Solidity source:
# a block comment, a line comment, a double-quoted string literal, or a
# single-quoted char / string literal. String literals are matched (not only
# comments) so a ``//`` or ``/*`` *inside* a string never starts a comment, and a
# quote inside a comment never starts a string. Escaped quotes (``\"`` / ``\'``)
# are consumed by the ``\\.`` branch so they do not terminate the literal early.
#
# Each delimited span also accepts end-of-input as a closing delimiter
# (``(?:\*/|$)`` / ``(?:"|$)`` / ``(?:'|$)``), so an *unterminated* comment or
# string that runs to EOF — common in partial / non-compiling input such as a
# diff hunk — is still blanked rather than surviving as apparent live code. The
# real closer is listed first in each alternation, so well-formed input is
# unaffected. ``$`` is zero-width, so length preservation (below) is unchanged.
_NONCODE_RE = re.compile(
    r"/\*.*?(?:\*/|$)"              # /* block comment */ (may span lines; EOF-tolerant)
    r"|//[^\n]*"                    # // line comment
    r'|"(?:\\.|[^"\\\n])*(?:"|$)'   # "double-quoted string literal" (EOF-tolerant)
    r"|'(?:\\.|[^'\\\n])*(?:'|$)",  # 'single-quoted char / string literal' (EOF-tolerant)
    re.DOTALL,
)


def strip_noncode(src: str, *, strings: bool = True) -> str:
    """Blank out comments and (optionally) string literals from Solidity source.

    Removes ``//`` line comments, ``/* ... */`` block comments (including
    multi-line ones) and, when *strings* is true, ``"..."`` / ``'...'`` string
    and char literals — so a construct that appears only inside a comment or a
    string is not mistaken for live code.

    Line numbers are preserved: every stripped span is replaced character-for-
    character with spaces, and newlines inside the span are kept. The result is
    therefore the same length as *src* and every byte offset (and hence every
    ``line_of`` result and ``splitlines`` index) is unchanged — a drop-in for the
    raw text that carries no comment/string false positives.

    Pass ``strings=False`` to keep string literals intact (still skipping over
    them so their contents cannot start a comment) — needed by scanners such as
    ``encoding_scan`` whose detections read type strings like an EIP-712
    ``TYPEHASH`` literal.
    """
    def _repl(m: re.Match[str]) -> str:
        span = m.group(0)
        if not strings and span[:1] in ('"', "'"):
            return span  # a string literal, kept verbatim
        return re.sub(r"[^\n]", " ", span)

    return _NONCODE_RE.sub(_repl, src)


def decl_start(text: str, at: int) -> int:
    """First non-whitespace offset at or after *at*.

    A statement-anchored declaration pattern spells its anchor
    ``(?:^|(?<=[;{}]))\\s*``: the anchor itself is zero-width, but the ``\\s*``
    that follows it is not, so ``m.start()`` lands on the newline **ending the
    previous line** and every declaration reports one line early. Skipping the
    whitespace is what turns the match offset back into the declaration's own
    position. (#3625)
    """
    i = max(0, int(at))
    while i < len(text) and text[i].isspace():
        i += 1
    return i


def brace_end(text: str, open_brace: int) -> int:
    """Offset of the ``}`` closing the ``{`` at *open_brace*, or ``len(text)``."""
    depth = 0
    for i in range(open_brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


#: Anything that opens a brace-delimited scope which is NOT contract scope. A
#: declaration inside one of these is a local, a parameter or a struct member,
#: never a state variable.
_MEMBER_KEYWORD_RE = re.compile(
    r"\b(?:function|modifier|constructor|struct|enum|receive|fallback"
    r"|event|error)\b"
)


def blank_member_bodies(body: str) -> str:
    """*body* with every function / struct / enum body blanked, offsets kept.

    The structural way to tell a **state variable** from a local: only what is
    left after the member bodies are blanked sits at contract scope. Length- and
    line-preserving, so every offset and ``line_of`` result still lines up with
    the original.

    Lifted out of ``storage_slot_map`` (which has done it correctly since #2586)
    because two other readers of the same shape were solving it the wrong way —
    by requiring an explicit visibility keyword, on the stated theory that
    "locals never carry one". True, but neither do state variables have to:
    Solidity defaults a state variable to ``internal``. On a real Code4rena
    target that declared all eleven of its accounting scalars bare, both
    value-flow producers reported a zero value surface and one of them wrote
    "this contract keeps no internal accounting state in scope" — a positive
    claim its own funnel had seen nothing to support. (#3625)
    """
    out = list(body)
    pos = 0
    while True:
        m = _MEMBER_KEYWORD_RE.search(body, pos)
        if m is None:
            break
        brace = body.find("{", m.end())
        semi = body.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            pos = m.end()   # an abstract/interface declaration — no body
            continue
        end = brace_end(body, brace)
        for i in range(brace + 1, end):
            if out[i] != "\n":
                out[i] = " "
        pos = end
    return "".join(out)
