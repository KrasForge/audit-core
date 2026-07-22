"""Abstract-interpretation engine core — CFG fixpoint + widening (#2100).

audit-core has no *sound* analysis: every ``*_scan`` is a heuristic that can miss.
Abstract interpretation (Cousot) computes an over-approximation of all reachable
states, so "the analyzer says safe" can mean *proven* safe. This is the
dependency-free framework — the ``logic/datalog.py`` of the soundness track: an
abstract-domain (lattice) interface, a CFG, and a chaotic-iteration **fixpoint
with widening** that terminates even over loops of an infinite-height domain.

Concrete domains (intervals #2103, a relational domain #2104) plug into
:class:`Lattice`; the engine here is domain-agnostic.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Generic, Protocol, TypeVar

A = TypeVar("A")


class Lattice(Protocol[A]):
    """An abstract domain: a lattice with a widening operator."""

    def bottom(self) -> A:
        """The least element (no information / unreachable)."""

    def join(self, x: A, y: A) -> A:
        """Least upper bound — merge information from two paths."""

    def leq(self, x: A, y: A) -> bool:
        """The partial order: is *x* at most as precise-general as *y*?"""

    def widen(self, old: A, new: A) -> A:
        """Widening — accelerates to a post-fixpoint so loops converge.

        A domain of finite height may return ``join(old, new)``; an
        infinite-height domain (intervals) must extrapolate to terminate.
        """


@dataclass(frozen=True, slots=True)
class CFG:
    """A control-flow graph: a start node and each node's successors."""

    start: str
    successors: dict[str, tuple[str, ...]]

    def nodes(self) -> set[str]:
        ns = {self.start, *self.successors.keys()}
        for succs in self.successors.values():
            ns.update(succs)
        return ns

    def preds(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {n: [] for n in self.nodes()}
        for node, succs in self.successors.items():
            for s in succs:
                out.setdefault(s, []).append(node)
        return out

    def loop_heads(self) -> set[str]:
        """Approximate loop heads: nodes that are a successor of a later-or-self
        node (a back-edge target). Detected via a DFS that marks back edges."""
        heads: set[str] = set()
        colour: dict[str, int] = {}  # 0=white,1=grey,2=black

        def dfs(u: str) -> None:
            colour[u] = 1
            for v in self.successors.get(u, ()):  # noqa: B023
                if colour.get(v, 0) == 1:
                    heads.add(v)  # back edge → v is a loop head
                elif colour.get(v, 0) == 0:
                    dfs(v)
            colour[u] = 2

        dfs(self.start)
        return heads


@dataclass
class _Result(Generic[A]):
    states: dict[str, A] = field(default_factory=dict)
    iterations: int = 0


def fixpoint(
    cfg: CFG,
    domain: Lattice[A],
    transfer: Callable[[str, A], A],
    entry_state: A,
    *,
    max_iterations: int = 10_000,
) -> dict[str, A]:
    """Compute the least (widened) fixpoint over *cfg* in *domain*.

    ``transfer(node, in_state)`` is the node's abstract semantics. Each node's
    in-state is the join of its predecessors' out-states; widening is applied at
    loop heads so an infinite-height domain terminates. The ``max_iterations``
    guard is a safety backstop, not the termination argument (widening is).
    """
    preds = cfg.preds()
    loop_heads = cfg.loop_heads()
    inn: dict[str, A] = {n: domain.bottom() for n in cfg.nodes()}
    inn[cfg.start] = entry_state
    out: dict[str, A] = {n: transfer(n, inn[n]) for n in cfg.nodes()}

    worklist: list[str] = sorted(cfg.nodes())
    iterations = 0
    while worklist and iterations < max_iterations:
        node = worklist.pop(0)
        iterations += 1
        # in[node] = entry (for start) joined with all predecessors' out.
        joined = entry_state if node == cfg.start else domain.bottom()
        for p in preds.get(node, []):
            joined = domain.join(joined, out[p])
        new_in = domain.widen(inn[node], joined) if node in loop_heads else joined
        if not domain.leq(new_in, inn[node]) or inn[node] != new_in:
            inn[node] = new_in
            new_out = transfer(node, new_in)
            if new_out != out[node]:
                out[node] = new_out
                for s in cfg.successors.get(node, ()):
                    if s not in worklist:
                        worklist.append(s)
    return out
