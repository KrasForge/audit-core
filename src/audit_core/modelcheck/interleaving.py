"""Multi-actor / tx-ordering interleaving model (design-level MEV) (#2085).

Front-running, sandwiching, and ordering-dependence are the p4 MEV lane's domain,
hunted per-pattern today. At the *design* level they are **interleaving** bugs — a
property that holds under one action order but breaks under an adversarial one. A
model checker explores all interleavings if the model exposes them, so this
generates a Quint model with multiple actors and a ``step`` that
nondeterministically picks *(actor, action)*, plus an ordering-independence
property whose counterexample is a concrete front-run/sandwich sequence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


def _ident(name: str) -> str:
    ident = re.sub(r"\W+", "_", name).strip("_")
    return ident or "x"


@dataclass(frozen=True, slots=True)
class InterleavingModel:
    """A generated interleaving spec + the ordering property to check."""

    spec: str
    property_name: str


def interleaving_spec(
    module: str,
    actors: list[str],
    actions: list[str],
    *,
    observable: str = "price",
) -> InterleavingModel:
    """Render a Quint interleaving model over *actors* × *actions*.

    ``step`` picks any actor and any action, so the checker explores every
    ordering; ``ordering_independent`` asserts *observable* does not depend on
    who moved first — its counterexample is a front-run/sandwich witness.
    """
    mod = _ident(module)
    actor_ids = [_ident(a) for a in actors] or ["alice", "bob"]
    action_ids = [_ident(a) for a in actions] or ["swap"]
    lines: list[str] = [f"module {mod} {{"]
    lines.append("  // actors take actions in an adversarial (any) order")
    lines.append("  var actor: str")
    lines.append(f"  var {_ident(observable)}: int")
    lines.append("  var history: List[str]")
    lines.append("")
    lines.append("  action init = all {")
    lines.append(f'    actor\' = "{actor_ids[0]}",')
    lines.append(f"    {_ident(observable)}' = 0,")
    lines.append("    history' = [],")
    lines.append("  }")
    lines.append("")
    for act in action_ids:
        lines.append(f"  action {act}(a: str) = all {{")
        lines.append("    actor' = a,")
        lines.append(f'    history\' = history.append("{act}:" + a),')
        lines.append(f"    // TODO: effect on {_ident(observable)}")
        lines.append("  }")
        lines.append("")
    # step: any actor, any action (the full interleaving).
    lines.append("  action step = any {")
    for act in action_ids:
        for a in actor_ids:
            lines.append(f'    {act}("{a}"),')
    lines.append("  }")
    lines.append("")
    prop = "ordering_independent"
    lines.append(f"  // Ordering-independence: {_ident(observable)} must not depend on move order.")
    lines.append(f"  val {prop} = true // TODO: relate the two orderings' {_ident(observable)}")
    lines.append("}")
    return InterleavingModel("\n".join(lines) + "\n", prop)


def front_run_pairs(actors: list[str], actions: list[str]) -> list[tuple[str, str, str]]:
    """Enumerate the (victim_action, attacker, attacker_action) front-run candidates.

    A design-level MEV surface is a pair of actions on the shared observable where
    one actor can move before another — the interleavings the model explores.
    """
    pairs: list[tuple[str, str, str]] = []
    for victim_action in actions:
        for attacker in actors:
            for attacker_action in actions:
                pairs.append((victim_action, attacker, attacker_action))
    return pairs
