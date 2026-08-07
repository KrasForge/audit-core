"""Phase 3 - Storage Copy pass.

A struct copied into ``memory``, mutated, and never written back: the mutation
is discarded and the storage the author meant to change is untouched.

```solidity
Bounty memory bounty = _bounties[bountyIds[i]];
require(bounty.active);
bounty.active = false;              // writes to the MEMORY copy, discarded
IERC20(bounty.token).transfer(msg.sender, bounty.amount);
```

``require(bounty.active)`` passes forever, so every bounty is re-claimable on
every settlement until the contract's balance is drained. That is a direct,
unauthenticated fund-drain path, and 907 findings across 10 analyzers and 72
detectors never named it (#3418).

The class has real history as a recurring Code4rena/Sherlock finding precisely
because the code *reads* correctly: ``bounty.active = false`` looks like a state
change on every line of review, and solc cannot warn — the assignment is legal.

The rule is purely syntactic and needs no dataflow:

1. a local declared ``T memory x = <state var>[...]`` or ``= <state var>.field``;
2. a later assignment to a **member** of ``x``;
3. no write-back (``<state var>[...] = x``) anywhere in the same function.

False positives are cheap to suppress and are suppressed here: a memory struct
built to be returned, passed to a call, or emitted never needs a write-back, and
a copy taken from a *local* or a function parameter is not a storage copy at all.

Severity note for triage: unlike most ``*_scan`` hits, a true positive here is
rarely informational. The mutation exists because the author intended a state
change, so a real hit is almost always a correctness bug and often a fund-safety
one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of, strip_noncode

#: ``Bounty memory bounty = _bounties[id];`` / ``= s.positions[user];``
#: The type must be capitalised: a struct type is, and this keeps ``uint256
#: memory`` style noise and the value types out. ``bytes``/``string`` memory
#: copies are excluded for the same reason — they have no members to mutate.
_MEMORY_COPY_RE = re.compile(
    r"\b([A-Z]\w*)\s*(?:\[\s*\])?\s+memory\s+(\w+)\s*=\s*([^;]+);",
)

#: The declaration this detector must never fire on: the author asked for a
#: reference, so the mutation lands in storage exactly as written.
_STORAGE_DECL_RE = re.compile(r"\b[A-Z]\w*\s*(?:\[\s*\])?\s+storage\s+(\w+)\b")

#: ``function f(Bounty memory b, uint256 amount)`` — a parameter is not a copy
#: of storage, so mutating it discards nothing the caller expected to keep.
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

#: A contract-level state variable: ``mapping(...) private _bounties;``,
#: ``Bounty[] public bounties;``, ``Config public config;``.
_STATE_VAR_RE = re.compile(
    r"\b(?:mapping\s*\([^;]*?\)|[A-Za-z_]\w*(?:\[\s*\])?)\s+"
    r"(?:public\s+|private\s+|internal\s+|override\s+)*(\w+)\s*[;=]",
)

#: A ``struct``/``enum`` declaration body, blanked before state vars are read.
_TYPE_BODY_RE = re.compile(r"\b(?:struct|enum)\s+\w+\s*\{[^}]*\}")

_TAG = "SWC-000 Discarded Write"


@dataclass(frozen=True)
class StorageCopyIssue:
    """A single storage-copy-scan exposure."""

    shape: str      # short kebab-case sub-class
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


def _match_brace(text: str, open_pos: int) -> int:
    depth = 0
    for i in range(open_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


@dataclass(frozen=True)
class _Func:
    name: str
    params: str
    body: str
    offset: int     # offset of the body's opening brace in the file text


def _functions(text: str) -> list[_Func]:
    out: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        depth, j = 0, paren
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        brace = text.find("{", j)
        semi = text.find(";", j)
        if brace == -1 or (semi != -1 and semi < brace):
            continue          # an interface / abstract declaration, no body
        end = _match_brace(text, brace)
        out.append(_Func(m.group(1), text[paren + 1:j], text[brace:end + 1], brace))
    return out


def _contract_level(text: str) -> str:
    """*text* with every function body blanked, leaving the declarations.

    What survives is where state variables live. Scanning the whole source would
    count a local as state and make every in-function copy look like a storage
    copy.
    """
    keep: list[str] = []
    cursor = 0
    for fn in _functions(text):
        if fn.offset < cursor:
            continue
        keep.append(text[cursor:fn.offset])
        cursor = fn.offset + len(fn.body)
    keep.append(text[cursor:])
    # …and without struct/enum bodies, whose FIELDS are not state variables. A
    # local sharing a name with a struct field would otherwise read as a copy of
    # state.
    return _TYPE_BODY_RE.sub(" ", "\n".join(keep))


def _state_vars(text: str) -> set[str]:
    return {m.group(1) for m in _STATE_VAR_RE.finditer(_contract_level(text))}


def _param_names(params: str) -> set[str]:
    out: set[str] = set()
    for part in params.split(","):
        words = part.split()
        if len(words) >= 2:
            out.add(words[-1])
    return out


def _copies_storage(rhs: str, state_vars: set[str], params: set[str]) -> str:
    """The state variable *rhs* reads, or ``""`` when it reads nothing stateful.

    ``_bounties[id]`` and ``s.positions[user]`` qualify; ``abi.decode(...)``,
    a parameter, a local and a bare constructor call do not.
    """
    m = re.match(r"\s*(\w+)\s*(\[|\.)", rhs)
    if not m:
        return ""
    root = m.group(1)
    if root in params:
        return ""
    return root if root in state_vars else ""


def _escapes(name: str, body: str) -> bool:
    """True when the copy leaves the function, so no write-back is expected.

    A memory struct built for a ``return``, handed to a call, or emitted is doing
    its job. Requiring "the member is assigned AND the local does not escape" is
    what keeps this at the zero-false-positive bar `scan_all` sets.
    """
    # The WHOLE struct, not one of its fields: `transfer(bounty.amount)` reads a
    # member and leaves the copy behind, while `_record(bounty)` hands the copy
    # on and makes a write-back somebody else's job. Without that distinction
    # the reported bug was suppressed by its own `IERC20(bounty.token).transfer`
    # line.
    bare = rf"\b{re.escape(name)}\b(?!\s*[.\[])"
    escape_patterns = (
        rf"\breturn\b[^;]*{bare}",
        rf"\bemit\b[^;]*{bare}",
        # Passed as an argument to a call: `f(x)`, `f(a, x)`.
        rf"\w\s*\([^;)]*{bare}[^;)]*\)",
        # Assigned wholesale to something else: `other = x;`
        rf"=\s*{re.escape(name)}\s*;",
    )
    return any(re.search(p, body) for p in escape_patterns)


def _written_back(name: str, source: str, body: str) -> bool:
    """True when the function assigns the copy back into storage."""
    return bool(
        re.search(rf"\b{re.escape(source)}\b[^;=]*=\s*{re.escape(name)}\s*;", body)
        # `_bounties[id].active = false;` — the author also writes the field
        # directly, so the memory mutation is a duplicate rather than the only
        # attempt at a state change.
        or re.search(rf"\b{re.escape(source)}\s*\[[^\]]*\]\s*\.\s*\w+\s*=", body),
    )


def find_storage_copy_issues(
    sources: list[tuple[str, str]],
) -> list[StorageCopyIssue]:
    """Every discarded-struct-write across the given ``(path, text)`` sources.

    Graceful-degradation house rule: coerce + guard every access, never crash on
    ``None``, a non-``str`` body, or an otherwise malformed upstream row.
    """
    issues: list[StorageCopyIssue] = []
    for entry in sources or ():
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue
        path, text = entry
        if not isinstance(text, str):
            continue
        code = strip_noncode(text)
        state_vars = _state_vars(code)
        if not state_vars:
            continue
        for fn in _functions(code):
            params = _param_names(fn.params)
            # A name re-declared as `storage` anywhere in the function is a
            # reference, whatever else it is: never flag it.
            storage_names = {
                m.group(1) for m in _STORAGE_DECL_RE.finditer(fn.body)
            }
            for decl in _MEMORY_COPY_RE.finditer(fn.body):
                name, rhs = decl.group(2), decl.group(3)
                if name in storage_names:
                    continue
                source = _copies_storage(rhs, state_vars, params)
                if not source:
                    continue
                after = fn.body[decl.end():]
                mutations = re.findall(
                    rf"\b{re.escape(name)}\s*\.\s*(\w+)\s*(?:[-+*/|&^]?)=(?!=)",
                    after,
                )
                if not mutations:
                    continue
                if _escapes(name, after) or _written_back(name, source, fn.body):
                    continue
                field = mutations[0]
                issues.append(StorageCopyIssue(
                    shape="storage-copy-discarded-write",
                    file=str(path),
                    line=line_of(code, fn.offset + decl.start()),
                    snippet=decl.group(0).strip()[:120],
                    rationale=(
                        f"`{name}` is a memory copy of `{source}`, and "
                        f"`{name}.{field}` is assigned in `{fn.name}` without "
                        f"the copy ever being written back. The mutation is "
                        f"discarded: storage keeps its old value, so any guard "
                        f"reading it stays satisfied and the operation can be "
                        f"repeated. Declare `{name}` as `storage`, or assign "
                        f"`{source}[...] = {name}` before returning"
                    ),
                ))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

# shape -> (severity, confidence).
_META: dict[str, tuple[str, str]] = {
    "storage-copy-discarded-write": ("high", "high"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_storage_copy_issues(sources):
        sev, conf = _META.get(issue.shape, ("high", "medium"))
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
        tool="storage-copy-scan", command="audit-core storage-copy-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
