"""Phase 1 — signature-level source skeleton.

Produces a compact, source-shaped view of the contracts: every contract /
interface / library / module, its declarations (state, events, errors, structs,
enums, traits) and its function / modifier **signatures** (with their doc
comments), but with function and modifier **bodies elided** to
``{ /* N lines */ }``. This captures the whole codebase's interface and control
surface at ~10-20% of the tokens of the raw source, so an LLM reviewer can read
the shape of everything and pull full bodies only for the functions it is
actually reviewing.

The skeletonizer is a light brace-matcher (no compiler): it blanks
string/comment content to locate the real braces, then elides each member body
in the original text so doc comments and declarations are preserved verbatim.
It is language-aware only in the small ways that matter for brace-matching:

* which keyword introduces a body-bearing member (``function`` / ``fn`` /
  ``fun`` / Tact's ``fun``/``init``/``receive``/``bounced``) — or, for **FunC**,
  which has no member keyword and no module wrapper, every top-level ``{…}``
  block *is* a function body;
* whether ``'`` opens a string (Solidity, Cairo short strings) or a
  lifetime/char (Rust-family), where getting it wrong would corrupt the scan;
* the comment style — C-style ``//`` / ``/* */`` for most, or FunC's ``;;`` /
  nested ``{- -}`` (whose braces would otherwise wreck brace matching).

Solidity plus the brace-based ecosystem packs — Rust
(Solana/CosmWasm/ink!/Soroban/Stylus), Cairo, Move, Sway, Aiken, and TON
(FunC + Tact) — are handled; other sources are passed through unchanged.
"""

from __future__ import annotations

import re
from pathlib import Path

# Directories that are almost always out-of-scope noise for a review.
_SKIP_DIRS = {
    "node_modules", "lib", "out", "artifacts", "cache", ".git", "coverage",
    "typechain", "typechain-types", "broadcast", "target",
}
_SKIP_HINTS = ("/test/", "/tests/", "/script/", "/scripts/", "/mock/", "/mocks/")

# Member keywords that introduce a brace-delimited body we want to elide.
# ``member=None`` (FunC) means "no keyword — every top-level brace block is one".
_MEMBER_SOL = re.compile(r"\b(function|constructor|modifier|fallback|receive)\b")
_MEMBER_RS = re.compile(r"\bfn\b")
_MEMBER_MOVE = re.compile(r"\bfun\b")
_MEMBER_TACT = re.compile(r"\b(fun|init|receive|bounced)\b")

# Top-level declaration names we surface in the per-file summary.
_DECL_SOL = re.compile(r"\b(?:abstract\s+contract|contract|interface|library)\s+(\w+)")
_DECL_RS = re.compile(r"\b(?:struct|enum|trait|mod)\s+(\w+)")
_DECL_MOVE = re.compile(r"\bmodule\s+(?:\w+::)?(\w+)")
_DECL_TACT = re.compile(r"\b(?:contract|trait|struct|message)\s+(\w+)")
_DECL_NONE = re.compile(r"(?!x)x")  # matches nothing (FunC has no type decls)


class _Lang:
    __slots__ = ("member", "decl", "squote_string", "comment_style")

    def __init__(self, member: re.Pattern[str] | None, decl: re.Pattern[str],
                 squote_string: bool, comment_style: str = "c") -> None:
        self.member = member          # what introduces an elidable body (None → all top-level)
        self.decl = decl              # what names a top-level declaration
        self.squote_string = squote_string  # is ``'`` a string delimiter here?
        self.comment_style = comment_style   # "c" (// /* */) or "func" (;; {- -})


# ``'`` is a string delimiter in Solidity and Cairo (short strings); in the
# Rust family it opens a lifetime (``'info``) or char literal, so treating it as
# a string would swallow real code — leave single quotes alone there.
_LANGS: dict[str, _Lang] = {
    ".sol": _Lang(_MEMBER_SOL, _DECL_SOL, True),
    ".rs": _Lang(_MEMBER_RS, _DECL_RS, False),
    ".cairo": _Lang(_MEMBER_RS, _DECL_RS, True),
    ".move": _Lang(_MEMBER_MOVE, _DECL_MOVE, False),
    ".sw": _Lang(_MEMBER_RS, _DECL_RS, False),
    ".ak": _Lang(_MEMBER_RS, _DECL_RS, False),
    ".tact": _Lang(_MEMBER_TACT, _DECL_TACT, False),
    # FunC: no member keyword, no module wrapper — every top-level {…} is a
    # function body; comments are ``;;`` / nested ``{- -}``.
    ".fc": _Lang(None, _DECL_NONE, False, "func"),
    ".func": _Lang(None, _DECL_NONE, False, "func"),
}


def _blank_run(out: list[str], lo: int, hi: int) -> None:
    """Blank ``out[lo:hi]`` to spaces, preserving newlines."""
    for k in range(lo, hi):
        if out[k] != "\n":
            out[k] = " "


def _blank_noncode(src: str, squote_string: bool = True,
                   comment_style: str = "c") -> str:
    """Return *src* with string-literal and comment content replaced by spaces
    (same length, newlines preserved), so brace/keyword scanning sees only code.

    When *squote_string* is false, ``'`` is left untouched (Rust lifetimes /
    char literals are not strings). *comment_style* is ``"c"`` (``//`` and
    ``/* */``) or ``"func"`` (FunC's ``;;`` and nested ``{- -}``)."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        two = src[i:i + 2]
        if comment_style == "func":
            if two == ";;":
                j = src.find("\n", i)
                j = n if j < 0 else j
                _blank_run(out, i, j)
                i = j
                continue
            if two == "{-":
                # FunC block comments nest; blank the whole run incl. the braces.
                depth, j = 0, i
                while j < n:
                    t = src[j:j + 2]
                    if t == "{-":
                        depth += 1
                        j += 2
                    elif t == "-}":
                        depth -= 1
                        j += 2
                        if depth == 0:
                            break
                    else:
                        j += 1
                _blank_run(out, i, min(j, n))
                i = j
                continue
        else:
            if two == "//":
                j = src.find("\n", i)
                j = n if j < 0 else j
                _blank_run(out, i, j)
                i = j
                continue
            if two == "/*":
                j = src.find("*/", i + 2)
                j = n if j < 0 else j + 2
                _blank_run(out, i, j)
                i = j
                continue
        c = src[i]
        if c == '"' or (c == "'" and squote_string):
            out[i] = " "
            i += 1
            while i < n:
                if src[i] == "\\":
                    out[i] = " "
                    if i + 1 < n:
                        out[i + 1] = " "
                    i += 2
                    continue
                if src[i] == c:
                    out[i] = " "
                    i += 1
                    break
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


def _match_brace(code: str, open_idx: int) -> int:
    """Index just past the '}' matching the '{' at *open_idx* in *code* (already
    blanked, so no strings/comments to worry about)."""
    depth = 0
    for i in range(open_idx, len(code)):
        ch = code[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(code)


def _skeletonize(src: str, lang: _Lang) -> str:
    """Return *src* with every member body elided to ``{ /* N lines */ }``."""
    code = _blank_noncode(src, lang.squote_string, lang.comment_style)
    spans: list[tuple[int, int]] = []  # (body_open, body_close) in original coords
    if lang.member is None:
        # FunC: no member keyword and no wrapper — every top-level (depth-0)
        # brace block is a function body. Match each and skip past it.
        i, n = 0, len(code)
        while i < n:
            if code[i] == "{":
                close = _match_brace(code, i)
                spans.append((i, close))
                i = close
                continue
            i += 1
    else:
        pos = 0
        for m in lang.member.finditer(code):
            if m.start() < pos:
                continue  # inside an already-elided body (e.g. a nested/`fn`-type)
            # From the keyword, the next top-level '{' opens the body; ';' means a
            # bodyless declaration (interface / abstract / trait stub) — keep it.
            brace = code.find("{", m.end())
            semi = code.find(";", m.end())
            if brace == -1 or (semi != -1 and semi < brace):
                continue
            close = _match_brace(code, brace)
            spans.append((brace, close))
            pos = close

    if not spans:
        return src
    out: list[str] = []
    last = 0
    for open_idx, close_idx in spans:
        out.append(src[last:open_idx])
        # Body content lines = interior newlines minus the one after `{`.
        n_lines = max(0, src[open_idx:close_idx].count("\n") - 1)
        out.append(f"{{ /* {n_lines} lines */ }}" if n_lines else "{ /* … */ }")
        last = close_idx
    out.append(src[last:])
    text = "".join(out)
    # Collapse the blank-line runs the elision leaves behind.
    return re.sub(r"\n[ \t]*\n[ \t]*\n+", "\n\n", text)


def skeletonize_solidity(src: str) -> str:
    """Return *src* (Solidity) with every function/modifier body elided.

    Kept as a named entry point; :func:`skeletonize` dispatches by language."""
    return _skeletonize(src, _LANGS[".sol"])


def skeletonize(src: str, suffix: str = ".sol") -> str:
    """Skeletonize *src* for the language implied by file *suffix*.

    Unknown suffixes pass through unchanged."""
    lang = _LANGS.get(suffix.lower())
    return src if lang is None else _skeletonize(src, lang)


def _in_scope(path: Path, scope: dict | None) -> bool:
    parts = set(path.parts)
    if parts & _SKIP_DIRS:
        return False
    posix = "/" + path.as_posix().lstrip("/") + "/"
    return not any(h in posix for h in _SKIP_HINTS)


def _declarations(src: str, lang: _Lang) -> list[str]:
    return lang.decl.findall(src)


def run_skeleton(repo: Path, scope: dict | None = None) -> dict:
    """Build the signature-level skeleton for every in-scope brace-language file."""
    repo = Path(repo).resolve()
    files: list[dict] = []
    blocks: list[str] = []
    orig_lines = skel_lines = 0
    candidates = sorted(
        p for suffix in _LANGS for p in repo.rglob(f"*{suffix}")
    )
    for path in candidates:
        rel = path.relative_to(repo)
        if not _in_scope(rel, scope):
            continue
        lang = _LANGS.get(path.suffix.lower())
        if lang is None:
            continue
        try:
            src = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        skel = _skeletonize(src, lang)
        o_lines = src.count("\n") + 1
        s_lines = skel.count("\n") + 1
        orig_lines += o_lines
        skel_lines += s_lines
        if lang.member is None:
            n_funcs = skel.count("{ /*")  # FunC: count of elided top-level bodies
        else:
            blanked = _blank_noncode(src, lang.squote_string, lang.comment_style)
            n_funcs = len(lang.member.findall(blanked))
        files.append({
            "path": rel.as_posix(),
            "contracts": _declarations(src, lang),
            "functions": n_funcs,
            "originalLines": o_lines,
            "skeletonLines": s_lines,
        })
        header = f"// ── {rel.as_posix()} "
        blocks.append(header + "─" * max(0, 60 - len(rel.as_posix())) + "\n" + skel.strip() + "\n")

    reduction = round(100 * (1 - skel_lines / orig_lines), 1) if orig_lines else 0.0
    return {
        "files": files,
        "totals": {
            "files": len(files),
            "originalLines": orig_lines,
            "skeletonLines": skel_lines,
            "reductionPct": reduction,
        },
        "skeleton": "\n".join(blocks),
    }
