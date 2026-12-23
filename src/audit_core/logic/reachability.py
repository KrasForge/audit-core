"""Prove access-control unreachability via CHC (z3 Fixedpoint) (#2096).

``invariant_discharge`` (#2014) drives z3's Fixedpoint/CHC engine to discharge
derived invariants. The same engine settles an access-control query: *is a
privileged sink reachable from an untrusted source?* CHC **proves** unreachability
(no derivation of ``reach(source, sink)``) rather than heuristically guessing.

The reachability relation over a finite call/capability graph is itself a
least-fixed-point. Logos explores it exactly (:mod:`audit_core.logic.logos`) — a
witness path when reachable (the counterexample), or a proof of unreachability
when no path exists. Without Logos the query raises ``LogosUnavailable``.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.logic import logos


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


def is_reachable(edges: dict[str, set[str]], source: str, sink: str) -> ReachabilityResult:
    """Reachability of *sink* from *source* over the graph *edges*."""
    path = logos.shortest_path(edges, source, sink)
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
