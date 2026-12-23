"""Phase 2 — state-machine / message-lifecycle reachability as Datalog (#2017).

``state_machine_analysis`` and ``message_lifecycle_analysis`` are, structurally,
reachability / lifecycle checks over a small transition graph:

- **reachable / unreachable states** — which states can actually be entered from
  the entry state. This *reuses the reachability relation from #2016*
  (:func:`graph_datalog.reachable_from`), so there is one closure implementation
  across call graphs, inheritance lattices, state machines, and message
  lifecycles.
- **dead-ends / unused states** — negation-as-failure over the transition edges,
  the ``statemachine.dl`` ruleset.

Every derivation carries the facts that produced it (why-provenance, #1989), and
the graphs are tiny (a handful of states), so the pure-Python engine is the right
tool (cf. ``openwiki/architecture/logic-layer.md``).
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.logic import Datalog
from audit_core.logic.rules import load as load_ruleset
from audit_core.phases.p1_fingerprinting.graph_datalog import reachable_from

RULESET = "statemachine"

Edge = tuple[str, str]


@dataclass(frozen=True, slots=True)
class StateReachability:
    """Reachability / negation derivations for one transition graph.

    A value object (#2046): built once by :func:`analyze_states` and thereafter
    only read. It was a plain ``@dataclass`` holding mutable ``set``/``list``
    fields, so a consumer doing ``derived.deadEnds.discard(x)`` silently mutated
    an analysis result in place and the object was unhashable for set-based
    dedup — hence frozen + slotted with immutable field types. (#2550)
    """

    reachable: frozenset[str] = frozenset()      # incl. the entry state
    unreachable: tuple[str, ...] = ()            # states, not reachable
    deadEnds: frozenset[str] = frozenset()       # incoming, no outgoing
    unused: frozenset[str] = frozenset()         # no edges at all


def _edge_adjacency(edges: list[Edge]) -> dict[str, list[str]]:
    adj: dict[str, list[str]] = {}
    for src, dst in edges:
        adj.setdefault(src, []).append(dst)
        adj.setdefault(dst, [])
    return adj


def analyze_states(
    states: list[str],
    edges: list[Edge],
    entry: str,
) -> StateReachability:
    """Reachability + negation derivations for *states* over *edges* from *entry*.

    ``reachable`` is ``{entry} ∪ reachable_from(entry)`` (the #2016 relation);
    ``unreachable`` preserves *states* order. ``deadEnds`` / ``unused`` come from
    the ``statemachine.dl`` negation rules.
    """
    adj = _edge_adjacency(edges)
    reachable = {entry} | reachable_from(adj, entry) if entry else set()

    eng = Datalog().add_rules(load_ruleset(RULESET))
    for s in states:
        eng.add_fact("st_state", (s,))
    for src, dst in edges:
        eng.add_fact("st_edge", (src, dst))
    model = eng.run()
    dead_ends = {str(s) for (s,) in model.query("st_dead_end")}
    unused = {str(s) for (s,) in model.query("st_unused")}

    unreachable = tuple(s for s in states if s not in reachable and s != entry)
    return StateReachability(
        reachable=frozenset(reachable),
        unreachable=unreachable,
        deadEnds=frozenset(dead_ends),
        unused=frozenset(unused),
    )
