"""The one place where audit-core reaches Logos, the solver engine (LOGOS-007).

Cut sets, Pareto frontiers, portfolios, state reachability and the Soufflé
comparison are solved there; audit-core keeps the phases, their inputs and the
reading of the results. Logos is optional: without it the callers report
``skipped`` with :func:`absent_reason`, never an empty result.
"""

from __future__ import annotations

from typing import Any

try:
    from logos import contracts as _contracts
    from logos import toolchain as _toolchain
    from logos.runners import datalog as _datalog
    from logos.runners import optimize as _optimize
    from logos.runners import statemachine as _statemachine

    HAS_LOGOS = True
except ImportError:
    HAS_LOGOS = False

ABSENT = "logos not installed (pip install logos-verify from KrasForge/Logos)"


class LogosUnavailable(RuntimeError):
    """Logos is absent, or it gave no answer. Never to be read as an empty answer."""


def _answer(receipt: dict[str, Any]) -> dict[str, Any]:
    result = receipt["result"]
    if not isinstance(result, dict):
        error = receipt["error"] or {"code": receipt["status"], "message": "no result"}
        raise LogosUnavailable(f"logos gave no answer: {error['code']}: {error['message']}")
    return result


def require() -> None:
    if not HAS_LOGOS:
        raise LogosUnavailable(ABSENT)


def optimize(kind: str, name: str, **problem: Any) -> dict[str, Any]:
    """The ``result`` of a ``logos.opt-problem-v1``."""
    require()
    return _answer(_optimize.run({"contract": _contracts.OPT, "name": name, "kind": kind, **problem}))


def souffle_available() -> bool:
    return HAS_LOGOS and bool(_toolchain.available("souffle"))


def souffle(rules: str, facts: dict[str, list[tuple[Any, ...]]], outputs: list[str], timeout: int) -> dict[str, set[tuple[Any, ...]]] | None:
    """What Soufflé derives, or ``None`` when it is absent or cannot run the program."""
    if not souffle_available():
        return None
    try:
        program = _datalog.Program.read(rules, facts)
        return dict(_datalog.souffle(program, outputs, _datalog.Limits(seconds=timeout)))
    except _contracts.LogosError:
        return None


def shortest_path(edges: dict[str, set[str]], source: str, sink: str) -> tuple[str, ...] | None:
    """The shortest path, or ``None`` when Logos explored every reachable state without meeting *sink*."""
    require()
    if source == sink:
        return (source,)
    nodes = sorted({source, sink, *edges, *(n for out in edges.values() for n in out)})
    name = {node: f"n{i}" for i, node in enumerate(nodes)}
    here = {"var": "node"}

    def at(node: str) -> dict[str, Any]:
        return {"op": "==", "args": [here, name[node]]}

    # One action per target, in the order of their names: that decides between paths of the same length.
    actions = [{"name": f"to_{name[node]}", "guard": {"op": "or", "args": [at(n) for n in nodes if node in edges.get(n, set())]},
                "effect": {"node": name[node]}} for node in nodes if any(node in out for out in edges.values())]
    receipt = _statemachine.run({
        "contract": _contracts.MODEL, "name": "reachability", "variables": {"node": {"type": "enum", "values": list(name.values())}},
        "init": at(source), "actions": [*actions, {"name": "stay", "effect": {"node": here}}], "terminal": True,
        "properties": [{"name": "never_there", "kind": "invariant", "expr": {"op": "not", "args": [at(sink)]}}]})
    if receipt["status"] == "REFUTED":
        node = {short: long for long, short in name.items()}
        return tuple(node[step["state"]["node"]] for step in receipt["counterexample"]["steps"])
    if receipt["status"] == "VERIFIED_BOUNDED" and receipt["bounds"]["exhaustive"]:
        return None
    raise LogosUnavailable(f"logos gave no answer: {receipt['error'] or receipt['status']}")
