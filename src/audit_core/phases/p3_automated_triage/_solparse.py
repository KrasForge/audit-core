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


#: ``bytes[] memory data = new bytes[](4);`` — a memory array whose length is an
#: integer literal, so every literal index into it is decidable by folding.
_LITERAL_ALLOC_RE = re.compile(
    r"\b[\w.]+(?:\s*\[\s*\])*\s+memory\s+(\w+)\s*=\s*"
    r"new\s+[\w.]+\s*\[\s*\]\s*\(\s*(\d+)\s*\)")

#: Any local/parameter binding of a name to a data location — ``uint[] memory
#: xs``, ``bytes calldata b``, ``Info storage i``. A superset of the literal
#: allocation above: a binding that is NOT a literal allocation still *shadows*
#: one in an enclosing scope, and it binds a length this pass cannot fold, so it
#: has to be recorded as a barrier rather than ignored.
_LOCAL_BINDING_RE = re.compile(
    r"\b[\w.]+(?:\s*\[\s*\])*\s+(?:memory|storage|calldata)\s+(\w+)\b")

#: ``path[2] =`` — a write at a literal index. ``(?!=)`` so a comparison
#: (``path[2] == x``) is not read as a write.
_LITERAL_INDEX_WRITE_RE = re.compile(r"\b(\w+)\s*\[\s*(\d+)\s*\]\s*=(?!=)")

#: ``path = something`` — a whole-array reassignment, which invalidates a folded
#: length. An indexed write does not match: ``\s*`` cannot cross the ``[``.
_REASSIGN_RE = re.compile(r"\b(\w+)\s*=(?!=)")


def brace_blocks(code: str) -> list[tuple[int, int]]:
    """``(open, close)`` offsets of every brace-delimited block in *code*.

    One left-to-right pass. An unclosed ``{`` (which is normal when the caller
    passes a function body sliced out of a larger file) runs to end of input, so
    a partial slice still yields a usable scope tree rather than nothing. Pass
    text that has already been through :func:`strip_noncode`, or a brace inside
    a comment or string literal will open a phantom scope.
    """
    blocks: list[tuple[int, int]] = []
    stack: list[int] = []
    for i, ch in enumerate(code):
        if ch == "{":
            stack.append(i)
        elif ch == "}" and stack:
            blocks.append((stack.pop(), i))
    for start in stack:
        blocks.append((start, len(code)))
    return blocks


def _enclosing_block(blocks: list[tuple[int, int]], pos: int) -> tuple[int, int]:
    """Innermost block containing *pos*, or the root scope of the whole text."""
    best = (-1, -1)
    for start, end in blocks:
        if start < pos <= end and start > best[0]:
            best = (start, end)
    return best if best[0] >= 0 else (-1, 1 << 62)


def literal_oob_index_writes(code: str) -> list[tuple[str, int, int, int]]:
    """``(array, length, index, offset)`` for provably out-of-bounds writes. Pure.

    Both the allocation length and the written index are integer literals, so
    the write reverts ``Panic(0x32)`` on every call with no dataflow, no loop
    analysis and no cross-function reasoning. Anything computed is left alone.

    **Resolution is block-scoped**, and that is the whole substance of this
    helper. Both call sites used to fold a flat ``name -> length`` dict over the
    text and join every write to it by name, last declaration winning. Two
    declarations of one name are ordinary Solidity — sibling ``if``/``else``
    branches, or simply two functions in one file — and the flat map merged them
    into an array that exists nowhere. On DeltaPrime it produced two
    ``severity: high, confidence: high`` findings against correct code:
    ``GmxV2PlusFacet`` writes ``data[3]`` into a ``new bytes[](4)`` and was
    charged with the ``new bytes[](3)`` from a *different function 120 lines
    below*, and ``SmartLoanViewFacet`` had the length of its ``else`` branch
    combined with the max index of its ``if`` branch. Neither array was ever out
    of bounds, and the rationale asserted the result was "decidable without
    analysis" — which it is, once the analysis is of the right array. (#3789)

    A declaration is therefore attributed to the innermost brace block that
    encloses it, and a write resolves to the nearest declaration that is both
    *before* it and in a block that still contains it. A binding this pass
    cannot fold (a parameter, a ``storage`` pointer, a runtime length) shadows an
    outer one and yields nothing, so an unfoldable name is silent rather than
    charged to whichever literal happened to be nearby.
    """
    code = code or ""
    blocks = brace_blocks(code)
    # (decl offset, end of the declaration, name, folded length or None, scope)
    decls: list[tuple[int, int, str, int | None, tuple[int, int]]] = []
    for m in _LOCAL_BINDING_RE.finditer(code):
        alloc = _LITERAL_ALLOC_RE.match(code, m.start())
        length = int(alloc.group(2)) if alloc else None
        end = alloc.end() if alloc else m.end()
        decls.append((m.start(), end, m.group(1), length,
                      _enclosing_block(blocks, m.start())))
    if not decls:
        return []

    out: list[tuple[str, int, int, int]] = []
    for m in _LITERAL_INDEX_WRITE_RE.finditer(code):
        name, idx, at = m.group(1), int(m.group(2)), m.start()
        live = [d for d in decls
                if d[2] == name and d[0] < at and d[4][0] < at <= d[4][1]]
        if not live:
            continue  # not a local this pass declared — say nothing
        # Innermost scope first, then latest declaration within it.
        _, decl_end, _, length, _ = max(live, key=lambda d: (d[4][0], d[0]))
        if length is None or idx < length:
            continue
        # A whole-array reassignment between the allocation and the index makes
        # the folded length unsound, so say nothing rather than guess.
        if any(r.group(1) == name
               for r in _REASSIGN_RE.finditer(code[decl_end:at])):
            continue
        out.append((name, length, idx, at))
    return out


def match_forward(text: str, open_pos: int) -> int:
    """Index of the bracket closing the one at *open_pos*, or -1 if unbalanced."""
    depth = 0
    for i in range(open_pos, len(text)):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def is_named_arg_group(args: str) -> bool:
    """True when the whole argument list is one brace group -- ``f({a: 1, b: 2})``,
    Solidity's named-argument call form. Solidity has no brace literal usable as a
    positional argument (a struct literal needs its type: ``S({a: 1})``), so an
    argument list that *is* a single brace group closing at the end is
    unambiguously the named form and never a one-argument positional call."""
    args = args.strip()
    return (
        args.startswith("{")
        and args.endswith("}")
        and match_forward(args, 0) == len(args) - 1
    )


def top_level_args(args: str) -> int:
    """Count the arguments in a call's argument list, named form included.

    A named-argument call (``transfer({to: to, amount: amount})``) is counted by
    its entries inside the brace group, which is the call's real arity. Counting
    the brace group as one positional argument gets the arity wrong in *both*
    directions, and each direction has already shipped as a defect: erc20_scan
    dropped every named-argument ERC20 call (#3702), and gas_scan read the same
    call as a one-argument ``payable(x).transfer(v)`` and reported an ERC20 token
    transfer as a fixed-2300-gas ETH send (#3703). One counter, so a fix to the
    arity rule cannot land on only one of them again.
    """
    args = args.strip()
    if is_named_arg_group(args):
        args = args[1:-1].strip()
    if not args:
        return 0
    depth = 0
    count = 1
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            count += 1
    return count
