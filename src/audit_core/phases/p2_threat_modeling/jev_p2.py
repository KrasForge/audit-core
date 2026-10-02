"""What the Phase 2 producers share when they ask the typed-decision model. (#3714)

Phase 2 judges boundaries, assumptions, leaves and entry points, and almost
none of those records carries code: a boundary is a name and a sentence, a
leaf is a goal string, a queue entry is a function name. The model answers
from code, so every p2 consumer needs the same two things before it can ask:
the functions a record points at, and a state that carries their bodies
without breaking the cap. Both live here so that the eleven consumers do not
grow eleven candidate pickers.

The candidate pick is deterministic and deliberately dumb (a term hit in the
function's header or body). It only decides which code the model is shown;
the judgement is the model's, and with the model off nothing here runs.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import CHOICE_MIN_CONFIDENCE, MAX_STATE_CHARS, Answer
from audit_core.source_bodies import match_brace

PHASE = "p2"

#: The artifact path every p2 consumer string starts with.
THREAT_MODEL = "p2_threat_modeling/threat-model.json"

#: Bodies shown per record. jevscan's per-function shape answered well; four
#: functions with their contract skeletons stays well under the state cap on
#: any real contract, and a fifth rarely changes what a record is about.
MAX_FUNCTIONS = 4

_FN_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

#: Words that pick every function and so pick none.
_STOP = frozenset({
    "the", "and", "for", "with", "from", "into", "that", "this", "when", "then",
    "than", "over", "under", "after", "before", "protocol", "contract",
    "contracts", "function", "functions", "boundary", "external", "internal",
    "level", "trust", "data", "value", "values", "actor", "user", "users",
    "only", "must", "does", "each", "other", "they", "their", "uint256",
    "address", "return", "returns", "memory", "calldata", "public", "view",
})


@dataclass(frozen=True, slots=True)
class FnRef:
    """One function with a body in an in-scope Solidity file."""

    file: str
    name: str
    line: int
    header: str
    text: str  # header + body, lower-cased, for the term match


_index_memo: dict[tuple[str, str], tuple[FnRef, ...]] = {}
_index_lock = threading.Lock()


def reset() -> None:
    """Forget every indexed repo (tests, and a new run in one process)."""
    with _index_lock:
        _index_memo.clear()


def _scope_key(scope: Mapping | None) -> str:
    if not isinstance(scope, Mapping):
        return ""
    return repr((scope.get("inScope"), scope.get("outOfScope")))


def source_index(repo: Path | str, scope: Mapping | None = None) -> tuple[FnRef, ...]:
    """Every function with a body in the in-scope ``.sol`` files of *repo*."""
    from audit_core.sol_scope import in_scope_sol_files

    root = Path(repo)
    key = (str(root), _scope_key(scope))
    with _index_lock:
        hit = _index_memo.get(key)
    if hit is not None:
        return hit
    refs: list[FnRef] = []
    try:
        files = in_scope_sol_files(root, dict(scope) if isinstance(scope, Mapping) else None)
    except OSError:
        files = []
    for rel in files:
        try:
            src = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _FN_RE.finditer(src):
            brace = src.find("{", m.end())
            semi = src.find(";", m.end())
            if brace == -1 or (semi != -1 and semi < brace):
                continue  # bodyless: an interface or abstract declaration
            close = match_brace(src, brace)
            refs.append(FnRef(
                file=rel,
                name=m.group(1),
                line=src.count("\n", 0, m.start()) + 1,
                header=" ".join(src[m.start():brace].split()),
                text=src[m.start():close + 1].lower(),
            ))
    out = tuple(refs)
    with _index_lock:
        _index_memo[key] = out
    return out


def import_sites(
    repo: Path | str, needle: str, scope: Mapping | None = None, *, limit: int = 20,
) -> list[str]:
    """``file:line: text`` of each in-scope ``import`` line naming *needle*."""
    from audit_core.sol_scope import in_scope_sol_files

    if not needle:
        return []
    root = Path(repo)
    low = needle.lower()
    out: list[str] = []
    try:
        files = in_scope_sol_files(root, dict(scope) if isinstance(scope, Mapping) else None)
    except OSError:
        return []
    for rel in files:
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, 1):
            s = line.strip()
            if s.startswith("import") and low in s.lower():
                out.append(f"{rel}:{i}: {s}")
                if len(out) >= limit:
                    return out
    return out


def terms_of(*texts: Any) -> list[str]:
    """The distinctive lower-case words of *texts*, first-seen order."""
    seen: dict[str, None] = {}
    for t in texts:
        if isinstance(t, (list, tuple)):
            items = t
        else:
            items = [t]
        for item in items:
            for w in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", str(item or "")):
                low = w.lower().strip("_")
                if len(low) > 3 and low not in _STOP:
                    seen.setdefault(low, None)
    return list(seen)


def find_function(repo: Path | str, name: str, scope: Mapping | None = None) -> FnRef | None:
    """The first in-scope function called *name* (``Contract.fn`` accepted)."""
    bare = str(name or "").split("(")[0].split(".")[-1].strip()
    if not bare:
        return None
    for ref in source_index(repo, scope):
        if ref.name == bare:
            return ref
    return None


def candidate_functions(
    repo: Path | str,
    terms: Sequence[str],
    *,
    scope: Mapping | None = None,
    limit: int = MAX_FUNCTIONS,
) -> list[FnRef]:
    """The functions *terms* point at, best first, at most *limit*.

    A term in the header (name, modifiers) counts twice a term in the body,
    because ``onlyOwner`` on the signature says more about who crosses a
    boundary than ``owner`` read somewhere inside it.
    """
    # A crude stem, so a goal's "depositor" finds `deposit` and "rounding"
    # finds `roundUp`: prose and identifiers inflect the same word differently.
    low_terms = list(dict.fromkeys(
        t.lower()[:max(4, len(t) - 3)] for t in terms if t))
    if not low_terms:
        return []
    scored: list[tuple[int, str, int, FnRef]] = []
    for ref in source_index(repo, scope):
        head = ref.header.lower()
        score = sum(2 if t in head else 1 if t in ref.text else 0 for t in low_terms)
        if score:
            scored.append((-score, ref.file, ref.line, ref))
    scored.sort(key=lambda r: r[:3])
    return [r[3] for r in scored[:limit]]


def _size(obj: Any) -> int:
    import json

    return len(json.dumps(obj, default=str))


def code_state(
    repo: Path | str,
    refs: Iterable[FnRef],
    *,
    context: Mapping[str, Any] | None = None,
) -> dict:
    """``{**context, functions: [...], contracts: {...}}`` under the state cap.

    Each function comes from :func:`audit_core.jev_state.function_state`
    (redacted, read once per phase). A contract skeleton is added once per
    contract. A function that would take the state over the cap is left out
    whole, never cut, and the state says how many were left out, so an answer
    is never about a body the model only saw half of.
    """
    from audit_core.jev_state import function_state

    state: dict[str, Any] = dict(context or {})
    functions: list[dict] = []
    contracts: dict[str, str] = {}
    left_out = 0
    budget = int(MAX_STATE_CHARS * 0.9)
    for ref in refs:
        fs = function_state(repo, ref.file, ref.name)
        if "skippedReason" in fs:
            continue
        entry = {"file": fs.get("file"), "name": fs.get("name"),
                 "contract": fs.get("contract"), "function": fs.get("function")}
        ctx_name = str(fs.get("contract") or "")
        add_ctx = ctx_name and ctx_name not in contracts
        trial = {**state, "functions": [*functions, entry],
                 "contracts": {**contracts, **({ctx_name: fs.get("contract_context", "")} if add_ctx else {})}}
        if _size(trial) > budget:
            left_out += 1
            continue
        functions.append(entry)
        if add_ctx:
            contracts[ctx_name] = str(fs.get("contract_context", ""))
    state["functions"] = functions
    if contracts:
        state["contracts"] = contracts
    if left_out:
        state["functionsLeftOut"] = left_out
    return state


# ── reading answers ────────────────────────────────────────────────────────


def confident(answer: Answer | None) -> bool:
    """A Choice or Score answer clears the bar to replace a heuristic value."""
    return answer is not None and answer.confidence >= CHOICE_MIN_CONFIDENCE


def score_label(answer: Answer | None, levels: Sequence[str]) -> str:
    """The most likely Score level's label, or ``""`` below the bar."""
    if not confident(answer):
        return ""
    assert answer is not None
    lvl = answer.level
    return levels[lvl] if 0 <= lvl < len(levels) else ""


def merge_tm_jev(result: Any, existing_tm: Mapping | None, key: str, value: Any) -> None:
    """Set ``threat-model.json`` ``jev[key]``, keeping the other producers' keys.

    The CLI and MCP merge a producer's ThreatModel over the accumulated one
    with a top-level ``update``, so a producer that wrote ``jev`` without the
    keys already there would erase another producer's record.
    """
    prior = (existing_tm or {}).get("jev") if isinstance(existing_tm, Mapping) else None
    merged = dict(prior) if isinstance(prior, Mapping) else {}
    merged.update(result.jev or {})
    merged[key] = value
    result.jev = merged


def session(output_dir: Path | str | None) -> jev.Session:
    return jev.Session(output_dir=output_dir, phase=PHASE)
