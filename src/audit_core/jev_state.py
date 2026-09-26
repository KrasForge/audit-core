"""State assembly for typed-model questions: a function's body and its context. (#3859)

Function bodies are not in the artifacts. Almost every producer from p2 onward
reads only the p1 JSON, and Phase 4 artifacts carry names and ``file:line``,
not code (``docs/jev-integration.md`` §1, finding 2). A typed model answering
"is this function guarded?" needs the function, so this module is the shared
way to get it: :func:`function_state` returns the body, the enclosing
contract's declarations and modifiers, and whichever upstream facts the caller
names, capped and redacted, memoised per phase.

The brace-matching extraction used to exist three times, privately, in
``surface_sweep._func_bodies``, ``lane_briefing._brace_block`` and
``business_logic_review._function_body``. :func:`match_brace` is the one
implementation all three now delegate to, so a fix to brace matching (a ``{``
inside a string, a bodyless interface declaration) lands once.
"""

from __future__ import annotations

import os
import re
import threading
from pathlib import Path
from typing import Any

from audit_core.jev import STATE_CAP_CHARS

# ── the shared extractor ────────────────────────────────────────────────────


def match_brace(text: str, open_idx: int) -> int | None:
    """Index of the ``}`` closing the ``{`` at *open_idx*, or ``None`` if unclosed."""
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def body_brace(text: str, after: int) -> int:
    """The ``{`` opening a body declared at *after*, or ``-1`` for a bodyless one.

    A ``;`` before the next ``{`` means an interface/abstract declaration; the
    ``{`` after it belongs to something else. (#2362)
    """
    brace = text.find("{", after)
    semi = text.find(";", after)
    if brace == -1 or (semi != -1 and semi < brace):
        return -1
    return brace


_FUNC_DECL_RE = re.compile(
    r"\b(?:function\s+(?P<name>\w+)|(?P<special>constructor|receive|fallback)|"
    r"modifier\s+(?P<mod>\w+)|fn\s+(?P<rs>\w+))\s*\(")
_CONTRACT_RE = re.compile(
    r"\b(?P<kind>abstract\s+contract|contract|interface|library)\s+(?P<name>\w+)[^{;]*\{")
_STATE_DECL_RE = re.compile(
    r"^[ \t]*(?:mapping\s*\([^;{}]*?\)[^;(){}]*|"
    r"(?:u?int\d*|address(?:\s+payable)?|bool|bytes\d*|string|[A-Z]\w*)"
    r"(?:\[\d*\])*\s+[^;(){}]*);", re.M)


def _blank_comments(text: str) -> str:
    """Blank comments while keeping offsets, so line numbers stay true."""
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r"//[^\n]*", _blank, re.sub(r"/\*.*?\*/", _blank, text, flags=re.S))


def functions(text: str) -> list[dict]:
    """Every function-like declaration WITH a body: name, span, line. Pure."""
    code = _blank_comments(text)
    out = []
    for m in _FUNC_DECL_RE.finditer(code):
        name = m.group("name") or m.group("special") or m.group("mod") or m.group("rs")
        brace = body_brace(code, m.end())
        if brace == -1:
            continue
        close = match_brace(code, brace)
        end = len(text) if close is None else close + 1
        out.append({
            "name": name,
            "kind": "modifier" if m.group("mod") else "function",
            "start": m.start(),
            "end": end,
            "line": code.count("\n", 0, m.start()) + 1,
            "endLine": code.count("\n", 0, end) + 1,
        })
    return out


def function_body(text: str, name_or_line: str | int) -> dict | None:
    """The declaration covering *name_or_line*, with its source text. Pure.

    A line number selects the innermost function whose span contains it; a
    name selects the first declaration with that name that has a body.
    """
    funcs = functions(text)
    hit = None
    if isinstance(name_or_line, int) or (isinstance(name_or_line, str) and name_or_line.isdigit()):
        line = int(name_or_line)
        covering = [f for f in funcs if f["line"] <= line <= f["endLine"]]
        if covering:
            hit = min(covering, key=lambda f: f["endLine"] - f["line"])
    else:
        name = str(name_or_line).split("(")[0].split(".")[-1].strip()
        hit = next((f for f in funcs if f["name"] == name), None)
    if hit is None:
        return None
    return {**hit, "source": text[hit["start"]:hit["end"]]}


def enclosing_contract(text: str, offset: int) -> dict | None:
    """The contract/interface/library whose body contains *offset*. Pure."""
    code = _blank_comments(text)
    best = None
    for m in _CONTRACT_RE.finditer(code):
        brace = m.end() - 1
        close = match_brace(code, brace)
        end = len(text) if close is None else close
        if brace <= offset <= end:
            if best is None or brace > best["brace"]:
                best = {"name": m.group("name"), "kind": " ".join(m.group("kind").split()),
                        "start": m.start(), "brace": brace, "end": end}
    return best


def contract_context(text: str, offset: int) -> dict:
    """The enclosing contract's skeleton, modifiers and state declarations. Pure."""
    c = enclosing_contract(text, offset)
    if c is None:
        return {}
    src = text[c["start"]:c["end"] + 1]
    try:
        from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity

        skel = skeletonize_solidity(src)
    except Exception:  # noqa: BLE001 - the skeleton is an aid; its absence is not an error
        skel = ""
    code = _blank_comments(src)
    header = code[: c["brace"] - c["start"]]
    inherits = re.search(r"\bis\s+([^{]+)$", header.strip())
    body = code[c["brace"] - c["start"] + 1:]
    # Only top-level (depth 0) statements of the contract body are state.
    top, depth = [], 0
    for ch in body:
        if ch == "{":
            depth += 1
            top.append(" ")
            continue
        if ch == "}":
            depth -= 1
            top.append(" ")
            continue
        top.append(ch if depth == 0 else ("\n" if ch == "\n" else " "))
    top_text = "".join(top)
    return {
        "contract": c["name"],
        "kind": c["kind"],
        "inherits": [x.strip() for x in inherits.group(1).split(",")] if inherits else [],
        "modifiers": sorted({m.group(1) for m in re.finditer(r"\bmodifier\s+(\w+)", code)}),
        "stateDeclarations": [
            " ".join(m.group(0).split()) for m in _STATE_DECL_RE.finditer(top_text)
            if not re.match(r"\s*(?:using|event|error|return|emit)\b", m.group(0))
        ],
        "skeleton": skel,
    }


# ── the memoised assembler ──────────────────────────────────────────────────

_MEMO: dict[tuple, dict] = {}
_MEMO_LOCK = threading.Lock()


def reset_memo() -> None:
    """Forget every assembled state. Call at a phase boundary."""
    with _MEMO_LOCK:
        _MEMO.clear()


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _resolve(repo: Path | str | None, file: str | Path) -> Path:
    p = Path(file)
    if not p.is_absolute() and repo is not None:
        p = Path(repo) / p
    return p


def _skip(reason: str, **extra: Any) -> dict:
    return {"function": "", "contract_context": {}, "skippedReason": reason, **extra}


def function_state(repo: Path | str | None, file: str | Path, line_or_name: str | int, *,
                   context: dict[str, Any] | None = None) -> dict:
    """The state a typed question about one function is asked over.

    Returns ``function`` (the body, declaration included), ``contract_context``
    (see :func:`contract_context`), ``file`` / ``line`` / ``name``, and every
    key of *context* under its own name (the invariant text, the finding
    record, the diff hunk). Redacted before it is returned. A state over
    :data:`~audit_core.jev.STATE_CAP_CHARS` comes back with a
    ``skippedReason`` and an empty body, never a truncated one; so does a file
    or function that cannot be found. Never raises.
    """
    path = _resolve(repo, file)
    try:
        mtime = os.stat(path).st_mtime_ns
    except OSError:
        return _skip(f"Jev state not built. The file {file} cannot be read.")
    key = (str(path), str(line_or_name), mtime)
    with _MEMO_LOCK:
        base = _MEMO.get(key)
    if base is None:
        try:
            text = _read(path)
        except OSError:
            return _skip(f"Jev state not built. The file {file} cannot be read.")
        fn = function_body(text, line_or_name)
        if fn is None:
            return _skip(f"Jev state not built. No function body for {line_or_name} in {file}.")
        base = {
            "file": str(file),
            "name": fn["name"],
            "line": fn["line"],
            "function": fn["source"],
            "contract_context": contract_context(text, fn["start"]),
        }
        with _MEMO_LOCK:
            _MEMO[key] = base
    state: dict[str, Any] = dict(base)
    for k, v in (context or {}).items():
        state[k] = v
    from audit_core.redact import redact_obj

    safe = redact_obj(state)
    assert isinstance(safe, dict)
    import json

    size = len(json.dumps(safe, sort_keys=True, separators=(",", ":"), default=str))
    if size > STATE_CAP_CHARS:
        # Try without the skeleton first: the body is the load-bearing part.
        slim = dict(safe)
        ctx = dict(slim.get("contract_context") or {})
        ctx.pop("skeleton", None)
        slim["contract_context"] = ctx
        size2 = len(json.dumps(slim, sort_keys=True, separators=(",", ":"), default=str))
        if size2 > STATE_CAP_CHARS:
            return _skip(
                f"Jev state not built. The state for {base['name']} is {size2} characters "
                f"and the cap is {STATE_CAP_CHARS}.",
                file=str(file), name=base["name"], line=base["line"])
        return slim
    return safe


def locus_state(repo: Path | str | None, locus: str, *, context: dict[str, Any] | None = None) -> dict:
    """:func:`function_state` from a ``file:line`` or ``file#function`` locus string."""
    loc = str(locus or "").strip()
    if "#" in loc:
        f, name = loc.split("#", 1)
        return function_state(repo, f, name, context=context)
    m = re.match(r"^(.*?):(\d+)(?::\d+)?(?:-\d+)?$", loc)
    if m:
        return function_state(repo, m.group(1), int(m.group(2)), context=context)
    return _skip(f"Jev state not built. The locus {locus!r} names no file and line.")


def file_state(repo: Path | str | None, file: str | Path, *, context: dict[str, Any] | None = None,
               max_chars: int = STATE_CAP_CHARS) -> dict:
    """A whole file as state (file-level questions: scope, prior-audit, ERC set)."""
    path = _resolve(repo, file)
    try:
        text = _read(path)
    except OSError:
        return _skip(f"Jev state not built. The file {file} cannot be read.")
    from audit_core.redact import redact_obj

    state = redact_obj({"file": str(file), "source": text, **(context or {})})
    assert isinstance(state, dict)
    if len(text) > max_chars:
        return _skip(
            f"Jev state not built. The file {file} is {len(text)} characters and the cap is "
            f"{max_chars}.", file=str(file))
    return state
