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
    #: Why no checker can decide this, or ``""``. A property whose formula
    #: references a predicate the spec does not define is not a property a
    #: solver can fail on — it is a parse error or a `QNT404`, and Quint aborts
    #: the WHOLE module on the first one. On the run that exposed this, 19 of 19
    #: properties came back `error` because a single `ordering_independent` line
    #: was unparseable, and 17 of the rest named `Policy_*` predicates nothing
    #: declares. Marked uncheckable, a property is omitted from the emitted spec
    #: and reported `skipped` with this reason, which is the honest answer and
    #: also stops one bad line taking the other 18 down with it. (#3641)
    uncheckable: str = ""

    def to_dict(self) -> dict:
        out = {"name": self.name, "kind": self.kind, "formula": self.formula,
               "description": self.description}
        if self.uncheckable:
            out["uncheckable"] = self.uncheckable
        return out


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


def no_deadlock(
    enabled_actions: list[str], *, declared: set[str] | None = None,
) -> TemporalProperty:
    """Some action is always enabled — the protocol never wedges.

    *declared* is the set of action names the emitted spec actually defines.
    The action list comes from the state machine PLUS `attack-surface.json`
    names, while the spec declares one action per state-machine TRANSITION, and
    the two were never reconciled: on one run the scaffold declared `init` and
    `step` and all 19 `enabled(...)` arguments were undefined. Even a fully
    extracted machine leaves the action set a superset of the transition set,
    because a `view` function is an action with no transition. `enabled()` over
    a name the spec does not declare is a `QNT404`, so the property is built
    from the intersection, and marked uncheckable when that is empty. (#3641)
    """
    names = [a for a in enabled_actions
             if declared is None or a in declared]
    if not names:
        return TemporalProperty(
            name="no_deadlock",
            kind="deadlock",
            formula="always(true)",
            description="At least one action is always enabled (no deadlock).",
            uncheckable=(
                "none of the model's action names is declared as an action in "
                "the emitted spec, so every `enabled(...)` argument would be "
                "undefined. The spec declares one action per state-machine "
                "TRANSITION; extract a machine with transitions and this "
                "becomes checkable"
            ),
        )
    disjunction = " or ".join(f"enabled({a})" for a in names)
    dropped = [a for a in enabled_actions if a not in names]
    return TemporalProperty(
        name="no_deadlock",
        kind="deadlock",
        formula=f"always({disjunction})",
        description=(
            "At least one action is always enabled (no deadlock)."
            + (f" {len(dropped)} model action(s) are not declared in the spec "
               f"and are not part of the disjunction: "
               f"{', '.join(dropped[:6])}" if dropped else "")
        ),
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
    """Render the properties as Quint temporal ``def``s to append to a spec.

    An `uncheckable` property is emitted as a COMMENT, not a def. Writing it as
    a def puts an undefined name in the module, and Quint aborts on the first
    error — so one such line returned `error` for every other property in the
    file. The comment keeps it visible in the spec a human reads while leaving
    the module parseable. (#3641)
    """
    lines: list[str] = []
    for p in properties:
        lines.append(f"  // {p.kind}: {p.description}")
        if p.uncheckable:
            lines.append(f"  // NOT CHECKED: {p.uncheckable}")
            lines.append(f"  // temporal {p.name} = {p.formula}")
            continue
        lines.append(f"  temporal {p.name} = {p.formula}")
    return "\n".join(lines) + ("\n" if lines else "")
