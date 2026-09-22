"""Phase 3 - Read-only and cross-function reentrancy pass.

The classic blind spot Slither misses: view functions read mid-callback by other
protocols (read-only reentrancy), and cross-function reentrancy via shared state
with a lock on one entry point but not its pair. This pass is a source-level
analysis (regex plus brace-matched function bodies) that reuses the call-graph
notion of an external-call-then-state-write to flag both classes.

This file adds the read-only reentrancy detector: a view getter that exposes
state which a sibling function writes after an external call, so an integrating
protocol calling the getter mid-callback consumes a stale value.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path
from typing import assert_never

from audit_core.logic import Datalog, Model
from audit_core.logic.provenance import leaf_facts, rule_chain
from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

from ._solparse import strip_noncode

# An external call that can hand control to an attacker before state settles.
# Includes the interface-cast form `IVault(v).withdraw()` so the offline (no
# call-graph) path matches the graph-backed one. (#1026)
# The cast argument admits one level of nesting: it is very often itself a
# call, and a flat ``[^()]*`` cannot cross the parens of ``asset()`` /
# ``factory.getPool(a,b)``, so ``IERC20(asset()).balanceOf(x)`` and
# ``IPool(factory.getPool(a,b)).swap(...)`` matched neither this alt nor
# the plain-receiver one and the call was invisible. (#3701)
_EXTERNAL_CALL_RE = re.compile(
    r"\.call\s*[({]|\.delegatecall|\.staticcall|\.transfer\s*\(|\.send\s*\(|"
    r"safeTransfer(?:From)?\s*\(|"
    r"\b[A-Z]\w*\s*\((?:[^()]|\([^()]*\))*\)\s*\.\s*\w+\s*\(")
# Mutability keyword as a whole word — `mods` includes the returns(...) clause, so
# a substring test misreads a mutating `returns (uint256 preview)` as view. (#1062)
_VIEW_PURE_RE = re.compile(r"\bview\b|\bpure\b")
# Visibility as whole words too — a substring test treats a return named
# `publicKeyHash` on an `internal` helper as `public` (externally reachable). (#1854)
_REACHABLE_RE = re.compile(r"\bexternal\b|\bpublic\b")

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(", re.MULTILINE)

_SKIP_DECL = (
    "using", "event", "error", "modifier", "function", "struct", "enum",
    "import", "pragma", "constructor", "return", "emit", "if", "for", "while",
    "require", "assembly", "mapping",
)
_STATEVAR_RE = re.compile(
    r"^(?:mapping\s*\(.*\)|[A-Za-z_][\w.\[\]]*)\s+"
    r"(?:(?:public|private|internal|constant|immutable|override)\s+)*"
    r"(?P<name>\w+)\s*(?:=.*)?;$")


class ReentrancyKind(StrEnum):
    """The class of reentrancy exposure (#2044).

    A real ADT for the field previously typed ``kind: str  # read-only |
    cross-function``. ``StrEnum`` members serialise as and compare equal to
    their string value, so JSON artifacts and ``_DETECTOR`` lookups are
    unchanged.
    """

    READ_ONLY = "read-only"
    CROSS_FUNCTION = "cross-function"


@dataclass(frozen=True, slots=True)
class ReentrancyFinding:
    """A read-only or cross-function reentrancy exposure."""

    kind: ReentrancyKind
    file: str
    line: int
    function: str
    state_var: str
    sibling: str
    detail: str
    # Datalog why-provenance: the rules that fired ("via readonly") and the base
    # facts that satisfied them, so the finding shows its work downstream (#2051).
    # Empty when the finding was built without the engine (e.g. in a unit test).
    derivation: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        d = {
            "kind": self.kind,
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "stateVar": self.state_var,
            "sibling": self.sibling,
            "detail": self.detail,
        }
        if self.derivation:
            d["derivation"] = list(self.derivation)
        return d


@dataclass(frozen=True)
class _Func:
    name: str
    mods: str          # tokens between ) and { (visibility, mutability, modifiers)
    body: str
    line: int


def _state_vars(text: str) -> set[str]:
    """Best-effort set of contract-level state variable names (depth 1)."""
    names: set[str] = set()
    depth = 0
    for line in text.splitlines():
        stripped = line.strip()
        if depth == 1 and stripped and not stripped.startswith(_SKIP_DECL):
            m = _STATEVAR_RE.match(stripped)
            if m:
                names.add(m.group("name"))
        # mapping state vars (handled separately, still at depth 1)
        if depth == 1 and stripped.startswith("mapping"):
            mm = re.match(r"mapping\s*\(.*\)\s+(?:public\s+|private\s+|internal\s+)*"
                          r"(\w+)\s*;", stripped)
            if mm:
                names.add(mm.group(1))
        depth += line.count("{") - line.count("}")
    return names


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        # match parameter parens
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
            continue
        mods = text[j + 1:brace]
        # match body braces
        depth, k = 0, brace
        while k < len(text):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        funcs.append(_Func(
            name=m.group(1), mods=mods, body=text[brace:k + 1],
            line=text.count("\n", 0, m.start()) + 1,
        ))
    return funcs


@dataclass(frozen=True)
class GraphFacts:
    """Call-graph facts distilled from graph-analysis.json."""

    external_call_functions: frozenset[str]
    value_transfer_functions: frozenset[str]
    sinks: frozenset[str]


def _short(name: str) -> str:
    return name.split(".")[-1].split("(")[0].strip()


def graph_facts_from_artefact(graph_analysis: dict) -> GraphFacts:
    """Extract the external-call, value-transfer, and sink function sets.

    Function names are reduced to their short form so they match source-derived
    names regardless of contract qualification.
    """
    cg = graph_analysis.get("callGraph", {}) or {}
    ext = {
        _short(e.get("fromFunction", "")) for e in cg.get("externalCalls", []) or []
        if e.get("fromFunction")
    }
    sinks = {
        _short(s.get("function", "")) for s in cg.get("sinks", []) or []
        if s.get("function")
    }
    vt: set[str] = set()
    for c in cg.get("cycles", []) or []:
        if c.get("involvesValueTransfer"):
            vt.update(_short(n) for n in c.get("nodes", []) or [])
    return GraphFacts(frozenset(ext), frozenset(vt), frozenset(sinks))


def _makes_external_call(func: _Func, facts: GraphFacts | None) -> bool:
    """Whether a function makes an external call, per the graph or the source.

    The graph is *additive*, never authoritative. Consulting it exclusively when
    it was supplied meant a call graph that missed a low-level `.call` suppressed
    the source evidence outright, so on the graph-backed CLI/MCP path a
    cross-function reentrancy that the offline path reports was silently dropped
    — while the read-only detector, whose `_writes_after_external_call` checks
    the source first and only falls back to the graph, still fired on the same
    code. Both paths now use the union. (#2602)
    """
    if facts is not None and _short(func.name) in facts.external_call_functions:
        return True
    return bool(_EXTERNAL_CALL_RE.search(func.body))


def _write_re(var: str) -> str:
    """Regex source matching an assignment to — or mutation of — state var *var*.

    A plain ``=``/``+=`` test misses the write shapes that clear or bump state
    after an external call, so a CEI violation via `delete bal[msg.sender]`,
    `count++`, or `arr.pop()` was invisible to both detectors. This covers, in
    addition to plain and compound assignment (`= += -= *= /= %= &= |= ^= <<=
    >>=`): pre/post increment/decrement (`++`/`--`), `delete`, dynamic-array
    `.push`/`.pop`, and struct-member writes (`pos.debt = …`). (#1854)

    Subscripts repeat instead of being one optional group: allowing a single
    ``[...]`` meant a nested-mapping write — `allowance[o][sp] = v`,
    `userInfo[pid][user] -= amt`, `a[i][j].push(x)` — was not recognised as a
    state write at all, so neither detector could see that the two-dimensional
    accounting most staking/allowance code uses had been dirtied after an
    external call. (#2603)
    """
    v = re.escape(var)
    idx = r"(?:\s*\[[^\]]*\])*"                                   # [k], [k1][k2], ...
    return (
        rf"\bdelete\s+{v}\b"                                      # delete v / delete v[k]
        rf"|(?:\+\+|--)\s*{v}\b"                                  # ++v / --v
        rf"|\b{v}\b{idx}\s*\.\s*(?:push|pop)\s*\("                # v.push( / v.pop(
        rf"|\b{v}\b{idx}(?:\s*\.\s*\w+{idx})*"
        rf"\s*(?:=(?!=)|[-+*/%&|^]=|<<=|>>=|\+\+|--)"             # v[.member] <write-op>
    )


def _writes_after_external_call(
    func: _Func, state_vars: set[str], facts: GraphFacts | None,
) -> set[str]:
    """State vars written after the first external call in a function body.

    When graph facts confirm the call but the source scan cannot pinpoint it, the
    whole body is treated as after the call.
    """
    call = _EXTERNAL_CALL_RE.search(func.body)
    if call:
        tail = func.body[call.end():]
    elif facts is not None and _short(func.name) in facts.external_call_functions:
        tail = func.body
    else:
        return set()
    dirty: set[str] = set()
    for var in state_vars:
        if re.search(_write_re(var), tail):
            dirty.add(var)
    return dirty


def _is_view(func: _Func) -> bool:
    return bool(_VIEW_PURE_RE.search(func.mods))


# Shape 2 (relational joins). Read-only: a view getter exposes a state var a
# sibling writes after an external call. Cross-function: two reachable functions
# share a state var, one calling out, without a shared reentrancy lock. (#2006)
_RO_RULES = "readonly(F, V) :- reads(F, V), dirty(V).\n"
_CF_RULES = """
both_guarded(A, B) :- guarded(A), guarded(B).
reentrant(A, B, V) :- ext_writes(A, V), writes_b(B, V), ne(A, B),
                      not both_guarded(A, B).
"""


def _derivation(model: Model, pred: str, args: tuple) -> tuple[str, ...]:
    """Why-provenance for a derived tuple: the rules that fired then the base
    facts that satisfied them (#2051). Empty when provenance was not recorded."""
    deriv = model.why(pred, args)
    if deriv is None:
        return ()
    return tuple([f"via {r}" for r in rule_chain(deriv)] + leaf_facts(deriv))


def find_read_only_reentrancy(
    sources: list[tuple[str, str]], facts: GraphFacts | None = None,
) -> list[ReentrancyFinding]:
    """Flag view getters exposing state a sibling dirties after an external call.

    When *facts* is given, the external-call set comes from the call graph rather
    than a source re-scan.
    """
    findings: list[ReentrancyFinding] = []
    for path, text in sources:
        # Strip comments/strings so a `.call{` in a comment or a `"use .call()"`
        # literal can't fake an external call, and commented declarations can't
        # leak into `_state_vars`. Offsets are preserved, so `f.line` is exact. (#1854)
        text = strip_noncode(text)
        state_vars = _state_vars(text)
        if not state_vars:
            continue
        funcs = _functions(text)

        # var -> the sibling function that writes it after an external call
        dirty: dict[str, str] = {}
        for f in funcs:
            if _is_view(f):
                continue
            for var in _writes_after_external_call(f, state_vars, facts):
                dirty.setdefault(var, f.name)

        engine = Datalog().add_rules(_RO_RULES)
        for var in dirty:
            engine.add_fact("dirty", (var,))
        ro_meta: dict[str, _Func] = {}
        for f in funcs:
            # Only externally reachable (public/external) view getters can be read
            # by an integrating protocol mid-callback; internal/private helpers
            # aren't a read-only reentrancy surface. (#1854)
            if not _is_view(f) or not _is_reachable(f):
                continue
            fkey = f"{f.line}:{f.name}"
            for var in sorted(state_vars):
                if re.search(rf"\b{re.escape(var)}\b", f.body):
                    engine.add_fact("reads", (fkey, var))
            ro_meta[fkey] = f
        model = engine.run(provenance=True)
        for fkey, f in ro_meta.items():
            for var in sorted(state_vars):
                if model.contains("readonly", (fkey, var)):
                    findings.append(ReentrancyFinding(
                        kind=ReentrancyKind.READ_ONLY, file=path, line=f.line,
                        function=f.name, state_var=var, sibling=dirty[var],
                        detail=(f"view {f.name} exposes {var}, which {dirty[var]} "
                                "writes after an external call"),
                        derivation=_derivation(model, "readonly", (fkey, var)),
                    ))
    return findings


# -- cross-function reentrancy ------------------------------------------------

_GUARD_RE = re.compile(r"nonreentrant|noreentrant", re.IGNORECASE)


def _is_reachable(func: _Func) -> bool:
    # Whole words: a return named `publicKeyHash` on an `internal` helper must not
    # read as `public`/`external`, matching how `_is_view` was tightened. (#1854)
    return bool(_REACHABLE_RE.search(func.mods))


def _is_guarded(func: _Func) -> bool:
    return bool(_GUARD_RE.search(func.mods))


def _writes(body: str, var: str) -> bool:
    return bool(re.search(_write_re(var), body))


def find_cross_function_reentrancy(
    sources: list[tuple[str, str]], facts: GraphFacts | None = None,
) -> list[ReentrancyFinding]:
    """Flag an external-call function sharing mutable state with an unguarded pair.

    When a reachable function makes an external call and writes a state var, and
    another reachable function also writes that var, an attacker can reenter the
    second during the first's callback unless both share a reentrancy lock. When
    *facts* is given, the external-call set comes from the call graph.
    """
    findings: list[ReentrancyFinding] = []
    for path, text in sources:
        # Strip comments/strings before any regex matching (see the read-only
        # detector) so commented calls/writes don't create phantom pairs. (#1854)
        text = strip_noncode(text)
        state_vars = _state_vars(text)
        if not state_vars:
            continue
        funcs = _functions(text)
        reachable = [f for f in funcs if _is_reachable(f) and not _is_view(f)]

        engine = Datalog().add_rules(_CF_RULES)
        for x in reachable:
            if _is_guarded(x):
                engine.add_fact("guarded", (x.name,))
            for var in sorted(state_vars):
                if _writes(x.body, var):
                    engine.add_fact("writes_b", (x.name, var))
        candidates: list[tuple[_Func, str]] = []
        for a in reachable:
            if not _makes_external_call(a, facts):
                continue
            # Only vars written *after* the external call are the CEI hazard; a
            # strict-CEI function that writes before its trailing call is safe and
            # must not pair up (mirrors the read-only detector's gate). (#1854)
            for var in sorted(_writes_after_external_call(a, state_vars, facts)):
                engine.add_fact("ext_writes", (a.name, var))
                candidates.append((a, var))
        model = engine.run(provenance=True)
        seen: set[tuple[str, str, str]] = set()
        for a, var in candidates:
            for b in reachable:
                if not model.contains("reentrant", (a.name, b.name, var)):
                    continue
                key = (a.name, b.name, var)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(ReentrancyFinding(
                    kind=ReentrancyKind.CROSS_FUNCTION, file=path, line=a.line,
                    function=a.name, state_var=var, sibling=b.name,
                    detail=(f"{a.name} makes an external call and shares {var} "
                            f"with {b.name} without a shared reentrancy lock"),
                    derivation=_derivation(model, "reentrant", (a.name, b.name, var)),
                ))
    return findings


def run_reentrancy_pass(
    sources: list[tuple[str, str]], facts: GraphFacts | None = None,
) -> list[ReentrancyFinding]:
    """Run both reentrancy detectors, consuming graph facts when available."""
    return (find_read_only_reentrancy(sources, facts)
            + find_cross_function_reentrancy(sources, facts))


# -- static-analysis output --------------------------------------------------

_DASP = "DASP-1 Reentrancy"


def _detector_for(kind: ReentrancyKind) -> str:
    """Static-analysis detector id for a reentrancy kind.

    Exhaustive over :class:`ReentrancyKind`: the ``assert_never`` makes adding a
    new kind a type error here until this mapping handles it (#2047).
    """
    match kind:
        case ReentrancyKind.READ_ONLY:
            return "read-only-reentrancy"
        case ReentrancyKind.CROSS_FUNCTION:
            return "cross-function-reentrancy"
        case _ as unreachable:  # pragma: no cover - exhaustive over ReentrancyKind
            assert_never(unreachable)


def scan_findings(
    sources: list[tuple[str, str]], facts: GraphFacts | None = None,
) -> list[StaticAnalysisFinding]:
    """Reentrancy findings as StaticAnalysisFindings with path and at-risk var."""
    out: list[StaticAnalysisFinding] = []
    for f in run_reentrancy_pass(sources, facts):
        description = (
            f"[{_DASP}] {f.detail}; at-risk state {f.state_var}; "
            f"reentry path {f.function} to {f.sibling}"
        )
        # Attach the Datalog why-provenance so the finding shows its work in the
        # p8 report and gives the p7 dispute lane a structured basis (#2051).
        if f.derivation:
            description += f"; derived {', '.join(f.derivation)}"
        out.append(StaticAnalysisFinding(
            detector=_detector_for(f.kind),
            severity="high",
            file=f.file,
            line=f.line,
            description=description,
            confidence="medium",
        ))
    return out


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    """Wrap reentrancy findings in a static-analysis run."""
    return StaticAnalysisRun(
        tool="reentrancy-scan",
        command="audit-core reentrancy",
        pathFilters=[],
        findings=findings,
    )


def scan_repo(
    repo: Path, facts: GraphFacts | None = None,
) -> list[StaticAnalysisFinding]:
    """Scan a repo's in-scope Solidity for reentrancy findings."""
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)), facts)


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    """Append a reentrancy-scan run to a static-analysis artefact dict."""
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
