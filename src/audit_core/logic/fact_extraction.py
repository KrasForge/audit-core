"""Extract Datalog taint facts from the frontend AST — lights up ``taint.dl`` (#2055).

``taint.dl`` (#1988) expresses source→sink reachability as a handful of recursive
rules, but until now its only fact source was Slither's data-dependency IR
(``taint_datalog.py``) — so with Slither absent, the ruleset had nothing to chew
on. This adapter extracts the same fact vocabulary from the pure-Python frontend
AST (#2054), so the taint analysis runs under graceful degradation with no
external toolchain.

Facts produced (the vocabulary ``taint.dl`` consumes):

* ``source(V)``            — a param of an externally-reachable function (attacker input)
* ``param_of(F, i, P)``    — function ``F``'s i-th parameter is variable ``P``
* ``assign(V, U)``         — ``V`` derives from ``U`` (``V = … U …`` / ``V op= U``)
* ``passes_to(U, i, F)``   — ``U`` is passed as the i-th argument to a call of ``F``
* ``sink(V, Label)``       — ``V`` reaching a dangerous construct (call / selfdestruct / …)

Variables are qualified by ``contract.function`` scope so identically-named locals
in different functions do not collide (mirrors ``taint_datalog``).
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

import re

from audit_core.frontend import FunctionNode, SourceUnit, parse_sources
from audit_core.logic.datalog import Const

_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
# lhs (op)= rhs;  — plain and compound assignment to a bare identifier.
_ASSIGN_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)\s*([^;]+);")
# A call: name(args)  — captures the callee and the raw argument list.
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(([^()]*)\)")

# Dangerous sinks: (regex over the body, the label, the group holding the var).
_SINKS: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (re.compile(r"\bselfdestruct\s*\(\s*([A-Za-z_]\w*)\s*\)"), "selfdestruct", 1),
    (re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*call\b"), "low-level-call", 1),
    (re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*delegatecall\b"), "delegatecall", 1),
    (re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*transfer\s*\("), "value-transfer", 1),
)

_KEYWORDS = frozenset({
    "if", "for", "while", "return", "require", "assert", "emit", "revert",
    "memory", "storage", "calldata", "uint", "int", "address", "bool", "bytes",
    "true", "false", "new", "delete", "msg", "block", "tx", "this", "abi",
})


def _idents(expr: str) -> list[str]:
    return [t for t in _IDENT_RE.findall(expr) if t not in _KEYWORDS]


def _extract_function(
    scope: str, fn: FunctionNode, facts: dict[str, list[tuple[Const, ...]]]
) -> None:
    def q(v: str) -> str:
        return f"{scope}:{v}"

    for i, p in enumerate(fn.params):
        if not p.name:
            continue
        facts["param_of"].append((fn.name, i, q(p.name)))
        if fn.reachable:
            facts["source"].append((q(p.name),))

    body = fn.body
    if not body:
        return
    for m in _ASSIGN_RE.finditer(body):
        lhs, rhs = m.group(1), m.group(2)
        if lhs in _KEYWORDS:
            continue
        for u in _idents(rhs):
            facts["assign"].append((q(lhs), q(u)))
    for m in _CALL_RE.finditer(body):
        callee, arglist = m.group(1), m.group(2)
        if callee in _KEYWORDS:
            continue
        args = [a.strip() for a in arglist.split(",") if a.strip()]
        for i, arg in enumerate(args):
            if _IDENT_RE.fullmatch(arg) and arg not in _KEYWORDS:
                facts["passes_to"].append((q(arg), i, callee))
    for pattern, label, grp in _SINKS:
        for m in pattern.finditer(body):
            var = m.group(grp)
            if var in _KEYWORDS:
                continue
            facts["sink"].append((q(var), label))


def extract_taint_facts(
    sources: list[tuple[str, str]] | list[SourceUnit],
) -> dict[str, list[tuple[Const, ...]]]:
    """Extract the ``taint.dl`` fact dict from ``(path, text)`` sources or AST units.

    The result plugs straight into
    :func:`audit_core.phases.p3_automated_triage.taint_datalog.taint_flows`.
    """
    if sources and isinstance(sources[0], SourceUnit):
        units: list[SourceUnit] = sources  # type: ignore[assignment]
    else:
        units = parse_sources(sources)  # type: ignore[arg-type]
    facts: dict[str, list[tuple[Const, ...]]] = {
        "source": [], "param_of": [], "assign": [], "passes_to": [], "sink": [],
    }
    for unit in units:
        for contract in unit.contracts:
            for fn in contract.functions:
                _extract_function(f"{contract.name}.{fn.name}", fn, facts)
    return facts


def taint_flows_from_ast(sources: list[tuple[str, str]]) -> list:
    """Convenience: extract facts from source, then run the taint ruleset.

    Returns the flagged source→sink flows (``TaintFlow`` records). Pure and
    toolchain-free — the AST fallback for ``taint_datalog`` when Slither is absent.
    """
    from audit_core.phases.p3_automated_triage.taint_datalog import taint_flows

    return taint_flows(extract_taint_facts(sources))
