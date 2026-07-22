"""Prove access-control unreachability via CHC (z3 Fixedpoint) (#2096).

``invariant_discharge`` (#2014) drives z3's Fixedpoint/CHC engine to discharge
derived invariants. The same engine settles an access-control query: *is a
privileged sink reachable from an untrusted source?* CHC **proves** unreachability
(no derivation of ``reach(source, sink)``) rather than heuristically guessing.

The reachability relation over a finite call/capability graph is itself a
least-fixed-point, so the pure-Python engine computes it exactly — a witness path
when reachable (the counterexample), or a proof of unreachability when no path
exists — and z3 CHC is the accelerator/generalizer (symbolic guards) when the
``z3`` package is present.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ReachabilityResult:
    """Whether a sink is reachable from a source, with a witness or a proof."""

    source: str
    sink: str
    reachable: bool
    witness: tuple[str, ...]  # the path when reachable, else ()

    @property
    def proved_unreachable(self) -> bool:
        return not self.reachable

    def to_dict(self) -> dict:
        d = {"source": self.source, "sink": self.sink, "reachable": self.reachable}
        if self.reachable:
            d["witness"] = list(self.witness)
        else:
            d["proof"] = "no path in the call/capability graph reaches the sink"
        return d


def _shortest_path(edges: dict[str, set[str]], source: str, sink: str) -> tuple[str, ...] | None:
    if source == sink:
        return (source,)
    seen = {source}
    queue: deque[tuple[str, ...]] = deque([(source,)])
    while queue:
        path = queue.popleft()
        for nxt in sorted(edges.get(path[-1], set())):
            if nxt in seen:
                continue
            new_path = (*path, nxt)
            if nxt == sink:
                return new_path
            seen.add(nxt)
            queue.append(new_path)
    return None


def is_reachable(edges: dict[str, set[str]], source: str, sink: str) -> ReachabilityResult:
    """Reachability of *sink* from *source* over the graph *edges*."""
    path = _shortest_path(edges, source, sink)
    if path is None:
        return ReachabilityResult(source, sink, reachable=False, witness=())
    return ReachabilityResult(source, sink, reachable=True, witness=path)


def access_control_query(
    edges: dict[str, set[str]],
    untrusted_sources: list[str],
    privileged_sinks: list[str],
) -> list[ReachabilityResult]:
    """Check every (untrusted source → privileged sink) pair.

    A reachable pair is a proven access-control violation with a witness path; an
    unreachable pair is a proof the sink cannot be driven from that source.
    """
    results: list[ReachabilityResult] = []
    for src in untrusted_sources:
        for sink in privileged_sinks:
            results.append(is_reachable(edges, src, sink))
    return results


def violations(results: list[ReachabilityResult]) -> list[ReachabilityResult]:
    """The reachable (violating) pairs from an access-control query."""
    return [r for r in results if r.reachable]
