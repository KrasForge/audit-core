"""Assemble the state a typed-decision question is asked about. (#3859)

The typed model answers from the code, and from p2 onward the code is not in
the artifacts: a producer holds a function name or a ``file:line``. This helper
turns either into the state shape jevscan measured as the one that located
functions correctly: the function's body, the enclosing contract's skeleton
(its declarations, modifiers and every signature, bodies elided), and whatever
upstream facts the caller names (the invariant text, the finding record, the
diff hunk), each under its own key.

Three rules hold here so that no consumer has to remember them:

* **Redacted before it leaves.** The assembled state passes
  :func:`audit_core.redact.redact_obj`.
* **Capped, not truncated.** Over :data:`audit_core.jev.MAX_STATE_CHARS` the
  result carries a ``skippedReason`` and no body.
* **Read once per phase.** A memo keyed on ``(repo, file, function)`` means a
  phase that asks several questions about one function reads and parses it
  once; :func:`reset_memo` starts a new phase.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.jev import MAX_STATE_CHARS
from audit_core.source_bodies import function_at_line, function_body_span, match_brace

_CONTRACT_RE = re.compile(r"\b(?:abstract\s+contract|contract|interface|library)\s+(\w+)[^{;]*\{")

_memo: dict[tuple[str, str, str], dict] = {}
_memo_lock = threading.Lock()


def reset_memo() -> None:
    """Forget every assembled body (call between phases, and in tests)."""
    with _memo_lock:
        _memo.clear()


def _read(path: Path) -> str:
    """The one file read. A module function so a test can count calls."""
    return path.read_text(encoding="utf-8", errors="replace")


def _enclosing_contract(source: str, pos: int) -> tuple[str, int, int] | None:
    best = None
    for m in _CONTRACT_RE.finditer(source):
        if m.start() > pos:
            break
        open_idx = m.end() - 1
        close = match_brace(source, open_idx)
        if open_idx <= pos <= close:
            best = (m.group(1), m.start(), close)
    return best


def _contract_context(source: str, pos: int) -> str:
    """The enclosing contract with every function body elided."""
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity

    enc = _enclosing_contract(source, pos)
    if enc is None:
        return ""
    _, start, close = enc
    return skeletonize_solidity(source[start:close + 1]).strip()


def _locate(source: str, line_or_name: int | str) -> tuple[str, int, int, int] | None:
    if isinstance(line_or_name, int) or (isinstance(line_or_name, str) and line_or_name.isdigit()):
        return function_at_line(source, int(line_or_name))
    span = function_body_span(source, str(line_or_name))
    if span is None:
        return None
    return (str(line_or_name), *span)


def _size(obj: Any) -> int:
    return len(obj) if isinstance(obj, str) else len(json.dumps(obj, default=str))


def function_state(
    repo: Path | str,
    file: str,
    line_or_name: int | str,
    *,
    context: Mapping[str, Any] | None = None,
) -> dict:
    """``{file, function, name, line, contract, contract_context, **context}``.

    On a miss (no such file, no function at that line or name) the dict carries
    a ``skippedReason`` and no ``function``. Never raises.
    """
    from audit_core.redact import redact_obj

    path = Path(repo) / file if not Path(file).is_absolute() else Path(file)
    key = (str(Path(repo)), str(file), str(line_or_name))
    with _memo_lock:
        base = _memo.get(key)
    if base is None:
        base = _assemble(path, file, line_or_name)
        with _memo_lock:
            _memo[key] = base
    if "skippedReason" in base:
        return dict(base)
    state = dict(base)
    for k, v in (context or {}).items():
        state[k] = v
    state = redact_obj(state)  # type: ignore[assignment]
    if _size(state) > MAX_STATE_CHARS:
        return {"file": file, "skippedReason": (
            f"The state for {file}:{line_or_name} is over the {MAX_STATE_CHARS}-"
            f"character cap, so it was not assembled. It is not truncated, "
            f"because an answer about part of a function would read as an "
            f"answer about all of it.")}
    return state


def _assemble(path: Path, file: str, line_or_name: int | str) -> dict:
    try:
        source = _read(path)
    except OSError:
        return {"file": file, "skippedReason": f"{file} could not be read."}
    loc = _locate(source, line_or_name)
    if loc is None:
        return {"file": file, "skippedReason": f"No function found at {file}:{line_or_name}."}
    name, decl, _brace, close = loc
    enc = _enclosing_contract(source, decl)
    return {
        "file": file,
        "name": name,
        "line": source.count("\n", 0, decl) + 1,
        "contract": enc[0] if enc else "",
        "function": source[decl:close + 1],
        "contract_context": _contract_context(source, decl),
    }


def window_state(
    repo: Path | str,
    file: str,
    line: int,
    *,
    radius: int = 15,
    context: Mapping[str, Any] | None = None,
) -> dict:
    """``file:line ± radius`` lines, plus the enclosing function when there is one.

    The shape a static-analysis hit is judged on: the flagged line, its
    neighbourhood, and the detector's own rationale under ``context``.
    """
    from audit_core.redact import redact_obj

    path = Path(repo) / file if not Path(file).is_absolute() else Path(file)
    try:
        source = _read(path)
    except OSError:
        return {"file": file, "skippedReason": f"{file} could not be read."}
    lines = source.split("\n")
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    state: dict[str, Any] = {
        "file": file,
        "line": line,
        "snippet": "\n".join(f"{i}: {lines[i - 1]}" for i in range(lo, hi + 1)),
    }
    loc = function_at_line(source, line) if line > 0 else None
    if loc is not None:
        name, decl, _b, close = loc
        body = source[decl:close + 1]
        if len(body) < MAX_STATE_CHARS // 2:
            state["function"] = body
            state["name"] = name
    for k, v in (context or {}).items():
        state[k] = v
    state = redact_obj(state)  # type: ignore[assignment]
    if _size(state) > MAX_STATE_CHARS:
        return {"file": file, "skippedReason": (
            f"The state for {file}:{line} is over the {MAX_STATE_CHARS}-character cap.")}
    return state
