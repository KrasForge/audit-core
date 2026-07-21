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
tool (cf. ``docs/adr-001-datalog-engine.md``).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core.logic import Datalog
from audit_core.logic.rules import load as load_ruleset
from audit_core.phases.p1_fingerprinting.graph_datalog import reachable_from

RULESET = "statemachine"

Edge = tuple[str, str]


@dataclass
class StateReachability:
    """Reachability / negation derivations for one transition graph."""

    reachable: set[str] = field(default_factory=set)      # incl. the entry state
    unreachable: list[str] = field(default_factory=list)  # states, not reachable
    deadEnds: set[str] = field(default_factory=set)       # incoming, no outgoing
    unused: set[str] = field(default_factory=set)         # no edges at all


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

    unreachable = [s for s in states if s not in reachable and s != entry]
    return StateReachability(
        reachable=reachable,
        unreachable=unreachable,
        deadEnds=dead_ends,
        unused=unused,
    )
