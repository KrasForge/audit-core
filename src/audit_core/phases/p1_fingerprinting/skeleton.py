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
(Solana/CosmWasm/ink!/Soroban/Stylus), Cairo, Move, Sway, Aiken, TON
(FunC + Tact) and Circom — are handled; other sources are passed through
unchanged. Circom keeps its `signal` declarations through the elision:
they sit inside the template body and *are* the circuit's interface,
where every other language here declares its interface outside one.
"""

from __future__ import annotations

import os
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
_MEMBER_CIRCOM = re.compile(r"\b(template|function)\b")

# Declarations re-emitted from inside an elided Circom template body:
# the signal interface, and the `component main` instantiation that names
# the entry template and its public inputs.
_KEEP_CIRCOM = re.compile(r"\bsignal\b|\bcomponent\s+main\b")

# Top-level declaration names we surface in the per-file summary.
_DECL_SOL = re.compile(r"\b(?:abstract\s+contract|contract|interface|library)\s+(\w+)")
_DECL_RS = re.compile(r"\b(?:struct|enum|trait|mod)\s+(\w+)")
_DECL_MOVE = re.compile(r"\bmodule\s+(?:\w+::)?(\w+)")
_DECL_TACT = re.compile(r"\b(?:contract|trait|struct|message)\s+(\w+)")
_DECL_CIRCOM = re.compile(r"\b(?:template|function)\s+(\w+)")

#: The two shapes an elided body renders as, for the ``functions`` count.
#: The second is the keep-form a Circom template takes (declarations retained,
#: the rest replaced by a ``N more lines`` marker). Counting only the first
#: shape reported every signal-bearing template as ``functions: 0`` — elided in
#: the text but absent from the tally the p1 summary reports. (#3703)
_ELIDED_RE = re.compile(
    r"\{ /\* (?:\d+ lines|…) \*/ \}"
    r"|^[ \t]*/\* (?:\d+ more lines|…) \*/$",
    re.MULTILINE,
)
_DECL_NONE = re.compile(r"(?!x)x")  # matches nothing (FunC has no type decls)


class _Lang:
    __slots__ = ("member", "decl", "squote_string", "comment_style",
                 "nested_block_comments", "keep")

    def __init__(self, member: re.Pattern[str] | None, decl: re.Pattern[str],
                 squote_string: bool, comment_style: str = "c",
                 nested_block_comments: bool = False,
                 keep: re.Pattern[str] | None = None) -> None:
        self.member = member          # what introduces an elidable body (None → all top-level)
        self.decl = decl              # what names a top-level declaration
        self.squote_string = squote_string  # is ``'`` a string delimiter here?
        self.comment_style = comment_style   # "c" (// /* */) or "func" (;; {- -})
        # Does ``/* */`` nest here? (Rust family — see ``_blank_noncode``.)
        self.nested_block_comments = nested_block_comments
        #: Lines to re-emit verbatim from inside an elided body. ``None`` (every
        #: language but Circom) elides the body whole, exactly as before.
        #:
        #: Circom needs this because it puts the declarations that ARE the
        #: interface *inside* the body: a template's `signal input` / `signal
        #: output` lines are its signature, where Solidity's state variables sit
        #: outside every function body and survive elision for free. Eliding a
        #: Circom template whole would hand a reviewer `template Foo(n) { /* 42
        #: lines */ }` — the one file shape from which you cannot tell what the
        #: circuit consumes or proves, which is the question the skeleton exists
        #: to answer. (#3703)
        self.keep = keep


# ``'`` is a string delimiter in Solidity and Cairo (short strings); in the
# Rust family it opens a lifetime (``'info``) or char literal, so treating it as
# a string would swallow real code — leave single quotes alone there.
#
# ``nested_block_comments`` marks the Rust-family languages (Rust, Cairo, Move,
# Sway) where ``/* /* … */ */`` nests: closing at the *first* ``*/`` used to
# leave the tail of a commented-out region scanned as live code, so dead code
# was skeletonized as if it were part of the program (#3141).
_LANGS: dict[str, _Lang] = {
    ".sol": _Lang(_MEMBER_SOL, _DECL_SOL, True),
    ".rs": _Lang(_MEMBER_RS, _DECL_RS, False, nested_block_comments=True),
    ".cairo": _Lang(_MEMBER_RS, _DECL_RS, True, nested_block_comments=True),
    ".move": _Lang(_MEMBER_MOVE, _DECL_MOVE, False, nested_block_comments=True),
    ".sw": _Lang(_MEMBER_RS, _DECL_RS, False, nested_block_comments=True),
    ".ak": _Lang(_MEMBER_RS, _DECL_RS, False),
    ".tact": _Lang(_MEMBER_TACT, _DECL_TACT, False),
    # FunC: no member keyword, no module wrapper — every top-level {…} is a
    # function body; comments are ``;;`` / nested ``{- -}``.
    # Circom: `template` / `function` bodies are the elidable members, and
    # there is no wrapper declaration — a template IS the top-level decl.
    # C-style comments; ``'`` is not a string delimiter (no char/short-string
    # literal in the grammar), and ``/* */`` does not nest.
    ".circom": _Lang(_MEMBER_CIRCOM, _DECL_CIRCOM, False, keep=_KEEP_CIRCOM),
    ".fc": _Lang(None, _DECL_NONE, False, "func"),
    ".func": _Lang(None, _DECL_NONE, False, "func"),
}


def _blank_run(out: list[str], lo: int, hi: int) -> None:
    """Blank ``out[lo:hi]`` to spaces, preserving newlines."""
    for k in range(lo, hi):
        if out[k] != "\n":
            out[k] = " "


def _blank_noncode(src: str, squote_string: bool = True,
                   comment_style: str = "c",
                   nested_block_comments: bool = False) -> str:
    """Return *src* with string-literal and comment content replaced by spaces
    (same length, newlines preserved), so brace/keyword scanning sees only code.

    When *squote_string* is false, ``'`` is left untouched (Rust lifetimes /
    char literals are not strings). *comment_style* is ``"c"`` (``//`` and
    ``/* */``) or ``"func"`` (FunC's ``;;`` and nested ``{- -}``).

    *nested_block_comments* makes the C-style ``/* */`` run depth-counted the
    way FunC's ``{- -}`` already is — the Rust family nests them (#3141)."""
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
                if nested_block_comments:
                    # Rust/Cairo/Move/Sway nest ``/* */``; stopping at the first
                    # ``*/`` left the rest of a commented-out region scanned as
                    # code, so a disabled `fn` was emitted into the skeleton (and
                    # counted in ``files[].functions``) as if it were live, while
                    # a stray ``{`` after the inner ``*/`` ran ``_match_brace``
                    # to EOF and elided the remainder of the file (#3141).
                    depth, j = 0, i
                    while j < n:
                        t = src[j:j + 2]
                        if t == "/*":
                            depth += 1
                            j += 2
                        elif t == "*/":
                            depth -= 1
                            j += 2
                            if depth == 0:
                                break
                        else:
                            j += 1
                    j = min(j, n)
                else:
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
                    # Preserve a real newline after a line-continuation ``\`` —
                    # blanking must keep newlines (offsets / line counts intact).
                    if i + 1 < n and src[i + 1] != "\n":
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


def _body_brace(code: str, start: int) -> int:
    """Index of the ``{`` opening the body of the member whose keyword ends at
    *start*, or ``-1`` when the member is bodyless (a declaration terminated by
    ``;``) or unterminated.

    The scan tracks ``(``/``[`` depth and only accepts a ``{`` or ``;`` seen at
    depth 0. Two independent ``str.find`` calls used to decide this, so the
    ``;`` inside a fixed-size array type (``[u8; 32]``) read as a statement
    terminator and the member was treated as bodyless — its whole body was then
    emitted verbatim and never counted, which quietly voided the token
    reduction on exactly the Solana/Sway/Cairo files that use pubkey, hash and
    signature array types everywhere (#2889)."""
    depth = 0
    for i in range(start, len(code)):
        ch = code[i]
        if ch == "(" or ch == "[":
            depth += 1
        elif ch == ")" or ch == "]":
            depth -= 1
            if depth < 0:
                break  # walked out of an enclosing group — no body to elide
        elif depth == 0:
            if ch == "{":
                return i
            if ch == ";":
                return -1  # bodyless declaration (interface / trait stub)
    return -1


def _blank_for(src: str, lang: _Lang) -> str:
    """Blank *src*'s strings/comments using *lang*'s lexical rules."""
    return _blank_noncode(src, lang.squote_string, lang.comment_style,
                          lang.nested_block_comments)


def _kept_lines(
    src: str, code: str, open_idx: int, close_idx: int,
    keep: re.Pattern[str] | None,
) -> list[str]:
    """Lines inside the body span that *keep* says to re-emit verbatim.

    Matching runs against *code* — the blanked text — so a `signal` mentioned in
    a comment or a string is not resurrected into the skeleton as if it were a
    declaration. Blanking preserves length and newlines, so the blanked and
    original slices split into the same number of lines at the same offsets and
    the two can be zipped. Returns ``[]`` when the language sets no *keep*,
    which is every language but Circom. (#3703)
    """
    if keep is None:
        return []
    original = src[open_idx:close_idx].splitlines()
    blanked = code[open_idx:close_idx].splitlines()
    return [
        line.rstrip()
        for line, scan in zip(original, blanked, strict=False)
        if keep.search(scan)
    ]


def _skeletonize(src: str, lang: _Lang, code: str | None = None) -> str:
    """Return *src* with every member body elided to ``{ /* N lines */ }``.

    *code* is the already-blanked form of *src*; pass it when the caller has one
    to hand. ``run_skeleton`` blanks each file once and shares the result with
    :func:`_declarations` — the two used to blank the same source independently,
    doubling the module's hottest per-character loop (and its transient
    ``list(src)`` allocation) on every file of every p1 run (#3143)."""
    if code is None:
        code = _blank_for(src, lang)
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
            # From the keyword, the next depth-0 '{' opens the body; a depth-0
            # ';' means a bodyless declaration (interface / abstract / trait
            # stub) — keep it. Depth matters: a ';' inside brackets belongs to a
            # fixed-size array type, not to a declaration (#2889).
            brace = _body_brace(code, m.end())
            if brace == -1:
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
        kept = _kept_lines(src, code, open_idx, close_idx, lang.keep)
        if kept:
            body = "\n".join(kept)
            rest = max(0, n_lines - len(kept))
            tail = f"/* {rest} more lines */" if rest else "/* … */"
            # Indent the marker like the declarations it follows, so the elided
            # body reads as one block instead of a column-0 comment.
            indent = kept[0][:len(kept[0]) - len(kept[0].lstrip())]
            out.append("{\n" + body + f"\n{indent}{tail}\n}}")
        else:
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


def _explicitly_in_scope(rel_posix: str, scope: dict | None) -> bool:
    """True when ``scope.inScope`` names *rel_posix* outright. (#3301)

    An explicit engagement-scope entry is the auditor's own judgement and
    outranks the ``_SKIP_DIRS`` / ``_SKIP_HINTS`` heuristics below. Protocols do
    ship real, in-scope source under a directory literally named ``lib`` —
    Tracer's ``contracts/lib/Lib*.sol`` math libraries hold most of that
    codebase's value logic — and the heuristic used to win unconditionally, so
    the skeleton silently omitted them while scope.json said they were in scope.
    """
    if not isinstance(scope, dict):
        return False
    in_scope = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
    return any(rel_posix.startswith(s) for s in in_scope)


def _scope_reaches_into(rel_dir: str, scope: dict | None) -> bool:
    """True when some ``scope.inScope`` entry lives under directory *rel_dir*.

    The directory-walk counterpart of :func:`_explicitly_in_scope`: there the
    file path extends the scope entry, here the scope entry extends the
    directory path. (#3301)
    """
    if not isinstance(scope, dict):
        return False
    in_scope = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
    return any(s.startswith(rel_dir) for s in in_scope)


def _in_scope(path: Path, scope: dict | None) -> bool:
    rel_posix = path.as_posix()
    if _explicitly_in_scope(rel_posix, scope):
        return not any(
            rel_posix.startswith(s)
            for s in (scope.get("outOfScope") or [])  # type: ignore[union-attr]
            if isinstance(s, str)
        )
    # Lower-case the parts before matching ``_SKIP_DIRS``: the exact-name compare
    # walked a vendored ``Lib/`` or a build ``Target/`` — the *same* directory as
    # the lowercase name on macOS/Windows — straight into the skeleton, so the
    # token budget and ``reductionPct`` covered third-party code, while the
    # ``_SKIP_HINTS`` match right below was deliberately case-insensitive (#3147).
    parts = {p.lower() for p in path.parts}
    if parts & _SKIP_DIRS:
        return False
    # Case-insensitive hint match, so a ``/Test/`` or ``/Mocks/`` dir is skipped
    # too — the ``_SKIP_HINTS`` set is lower-cased.
    posix = "/" + rel_posix.lstrip("/").lower() + "/"
    if any(h in posix for h in _SKIP_HINTS):
        return False
    # Honour an explicit engagement scope when one is supplied, using the same
    # ``inScope`` / ``outOfScope`` path-prefix shape the other p1 detectors use.
    if isinstance(scope, dict):
        in_scope = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
        out_scope = [s for s in (scope.get("outOfScope") or []) if isinstance(s, str)]
        if in_scope and not any(rel_posix.startswith(s) for s in in_scope):
            return False
        if any(rel_posix.startswith(s) for s in out_scope):
            return False
    return True


def _declarations(src: str, lang: _Lang, code: str | None = None) -> list[str]:
    # Scan blanked code so a declaration keyword sitting in a comment or string
    # (``// interface Foo``, ``"library Ghost"``) isn't reported as a real decl.
    # *code* reuses the caller's blanked text when there is one (#3143).
    blanked = _blank_for(src, lang) if code is None else code
    return lang.decl.findall(blanked)


def run_skeleton(repo: Path, scope: dict | None = None) -> dict:
    """Build the signature-level skeleton for every in-scope brace-language file."""
    repo = Path(repo).resolve()
    files: list[dict] = []
    blocks: list[str] = []
    orig_lines = skel_lines = 0
    # Single tree walk, pruning always-noise dirs in-place so we never descend
    # into node_modules/lib/target — rather than one rglob pass per language.
    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        # Prune always-noise dirs, but never prune one that ``scope.inScope``
        # reaches into — otherwise the walk drops explicitly in-scope files
        # before ``_in_scope`` ever gets to honour the scope. (#3301)
        dirnames[:] = [
            d for d in dirnames
            if d.lower() not in _SKIP_DIRS
            or _scope_reaches_into(
                (Path(dirpath, d).relative_to(repo)).as_posix() + "/", scope,
            )
        ]
        for name in filenames:
            if Path(name).suffix.lower() in _LANGS:
                candidates.append(Path(dirpath) / name)
    candidates.sort()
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
        # Blank once and share the result with both consumers (#3143).
        code = _blank_for(src, lang)
        skel = _skeletonize(src, lang, code)
        o_lines = src.count("\n") + 1
        s_lines = skel.count("\n") + 1
        orig_lines += o_lines
        skel_lines += s_lines
        # ``functions`` = the number of member bodies actually elided (each renders
        # as ``{ /* N lines */ }`` or ``{ /* … */ }``); bodyless interface/trait
        # stubs and function-type state variables keep their ``;`` and are never
        # elided, so they don't count. Match the exact rendered marker rather than
        # the ``{ /*`` prefix, which a retained struct/enum whose body opens with a
        # block comment would otherwise inflate.
        n_funcs = len(_ELIDED_RE.findall(skel))
        files.append({
            "path": rel.as_posix(),
            "contracts": _declarations(src, lang, code),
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
