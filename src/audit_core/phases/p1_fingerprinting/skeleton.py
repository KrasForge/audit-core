"""Phase 1 — signature-level source skeleton.

Produces a compact, source-shaped view of the contracts: every contract /
interface / library, its state variables, events, errors, structs, enums and
modifier + function **signatures** (with their NatSpec), but with function and
modifier **bodies elided** to ``{ /* N lines */ }``. This captures the whole
codebase's interface and control surface at ~10-20% of the tokens of the raw
source, so an LLM reviewer can read the shape of everything and pull full bodies
only for the functions it is actually reviewing.

The skeletonizer is a light brace-matcher (no solc): it blanks string/comment
content to locate the real braces, then elides each member body in the original
text so NatSpec and declarations are preserved verbatim. Targets Solidity;
other sources are passed through unchanged (the ecosystem packs expose their own
function parsers).
"""

from __future__ import annotations

import re
from pathlib import Path

# Directories that are almost always out-of-scope noise for a review.
_SKIP_DIRS = {
    "node_modules", "lib", "out", "artifacts", "cache", ".git", "coverage",
    "typechain", "typechain-types", "broadcast",
}
_SKIP_HINTS = ("/test/", "/tests/", "/script/", "/scripts/", "/mock/", "/mocks/")

_MEMBER = re.compile(r"\b(function|constructor|modifier|fallback|receive)\b")


def _blank_noncode(src: str) -> str:
    """Return *src* with string-literal and comment content replaced by spaces
    (same length, newlines preserved), so brace/keyword scanning sees only code."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        if two == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue
        c = src[i]
        if c in ('"', "'"):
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


def skeletonize_solidity(src: str) -> str:
    """Return *src* with every function/modifier body elided to ``{ /* N lines */ }``."""
    code = _blank_noncode(src)
    spans: list[tuple[int, int]] = []  # (body_open, body_close) in original coords
    pos = 0
    for m in _MEMBER.finditer(code):
        if m.start() < pos:
            continue  # inside an already-elided body (e.g. a `function` type)
        # From the keyword, the next top-level '{' opens the body; ';' means a
        # bodyless declaration (interface / abstract / modifier stub) — keep it.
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


def _in_scope(path: Path, scope: dict | None) -> bool:
    parts = set(path.parts)
    if parts & _SKIP_DIRS:
        return False
    posix = "/" + path.as_posix().lstrip("/") + "/"
    return not any(h in posix for h in _SKIP_HINTS)


def _count_contracts(src: str) -> list[str]:
    return re.findall(r"\b(?:abstract\s+contract|contract|interface|library)\s+(\w+)", src)


def run_skeleton(repo: Path, scope: dict | None = None) -> dict:
    """Build the signature-level skeleton for every in-scope ``.sol`` file."""
    repo = Path(repo).resolve()
    files: list[dict] = []
    blocks: list[str] = []
    orig_lines = skel_lines = 0
    for sol in sorted(repo.rglob("*.sol")):
        rel = sol.relative_to(repo)
        if not _in_scope(rel, scope):
            continue
        try:
            src = sol.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        skel = skeletonize_solidity(src)
        o_lines = src.count("\n") + 1
        s_lines = skel.count("\n") + 1
        orig_lines += o_lines
        skel_lines += s_lines
        files.append({
            "path": rel.as_posix(),
            "contracts": _count_contracts(src),
            "functions": len(_MEMBER.findall(_blank_noncode(src))),
            "originalLines": o_lines,
            "skeletonLines": s_lines,
        })
        blocks.append(f"// ── {rel.as_posix()} " + "─" * max(0, 60 - len(rel.as_posix())) + "\n" + skel.strip() + "\n")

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
