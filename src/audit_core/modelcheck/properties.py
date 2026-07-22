"""Liveness / deadlock temporal properties — funds-recoverable, no permanent lock (#2084).

The p3 heuristics ``stuck_value_scan`` / ``pause_coverage_scan`` *approximate*
"value can get stuck" / "can it be unpaused" structurally, but those are
**temporal** properties a model checker settles: funds are *always eventually*
withdrawable; no state *permanently* locks; the protocol never deadlocks. This
generates those temporal formulas (Quint's ``always`` / ``eventually`` /
``implies``) so the design-level track (#2082) can check what code-level detectors
cannot express.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TemporalProperty:
    """A named temporal property with its Quint formula."""

    name: str
    kind: str  # safety | liveness | deadlock
    formula: str
    description: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "kind": self.kind, "formula": self.formula,
                "description": self.description}


def funds_recoverable(balance_expr: str, can_withdraw: str) -> TemporalProperty:
    """Funds held are always *eventually* withdrawable — no permanently stuck value."""
    return TemporalProperty(
        name="funds_recoverable",
        kind="liveness",
        formula=f"always(({balance_expr} > 0) implies eventually({can_withdraw}))",
        description="Any positive balance can always eventually be withdrawn.",
    )


def no_permanent_lock(is_locked: str, can_unlock: str) -> TemporalProperty:
    """A locked state is always *eventually* escapable — no permanent freeze."""
    return TemporalProperty(
        name="no_permanent_lock",
        kind="liveness",
        formula=f"always({is_locked} implies eventually({can_unlock}))",
        description="Any locked/paused state can always eventually be cleared.",
    )


def no_deadlock(enabled_actions: list[str]) -> TemporalProperty:
    """Some action is always enabled — the protocol never wedges."""
    disjunction = " or ".join(f"enabled({a})" for a in enabled_actions) or "false"
    return TemporalProperty(
        name="no_deadlock",
        kind="deadlock",
        formula=f"always({disjunction})",
        description="At least one action is always enabled (no deadlock).",
    )


def eventually_reaches(target_expr: str) -> TemporalProperty:
    """A desirable terminal/goal state is eventually reachable."""
    return TemporalProperty(
        name="eventually_reaches",
        kind="liveness",
        formula=f"eventually({target_expr})",
        description=f"The state {target_expr} is eventually reachable.",
    )


def as_quint_defs(properties: list[TemporalProperty]) -> str:
    """Render the properties as Quint temporal ``def``s to append to a spec."""
    lines: list[str] = []
    for p in properties:
        lines.append(f"  // {p.kind}: {p.description}")
        lines.append(f"  temporal {p.name} = {p.formula}")
    return "\n".join(lines) + ("\n" if lines else "")
