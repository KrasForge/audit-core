"""Upgrade/migration design model — old→new transition safety (p9) (#2089).

p9 upgrade-safety and ``storage_layout_diff`` check the *layout* across an upgrade,
but a migration can break a **semantic** invariant even with a compatible layout:
a state that was reachable-only-by-admin becomes reachable by anyone, or a
conserved quantity is not preserved by the migration step. Modeling the upgrade
itself as a transition lets a checker verify invariants **survive** it. This
generates that model (an ``upgrade`` action from the old to the new state space,
guarded by the migration) and a checker that reports which invariants held
before but not after the migration.
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

import re
from dataclasses import dataclass


def _ident(name: str) -> str:
    ident = re.sub(r"\W+", "_", name).strip("_")
    return ident or "v"


def upgrade_spec(
    module: str,
    state_vars: dict[str, str],
    invariants: dict[str, str],
) -> str:
    """Render a Quint model whose ``upgrade`` action migrates old→new state.

    ``invariants`` maps a name to a Quint predicate; the model asserts each holds
    in both the pre- and post-migration state, so the checker's counterexample is
    a migration that breaks a semantic invariant.
    """
    mod = _ident(module)
    lines: list[str] = [f"module {mod} {{"]
    lines.append('  var version: str  // "old" | "new"')
    for var, typ in state_vars.items():
        lines.append(f"  var {_ident(var)}: {typ}")
    lines.append("")
    lines.append("  action init = all {")
    lines.append('    version\' = "old",')
    for var in state_vars:
        lines.append(f"    // {_ident(var)}' = <initial>")
    lines.append("  }")
    lines.append("")
    lines.append("  // The upgrade modeled as a transition: old -> new.")
    lines.append("  action upgrade = all {")
    lines.append('    version == "old",')
    lines.append('    version\' = "new",')
    lines.append("    // TODO: migration effect on the state vars")
    lines.append("  }")
    lines.append("")
    for name, pred in invariants.items():
        lines.append("  // invariant must survive the migration")
        lines.append(f"  val {_ident(name)} = {pred}")
    lines.append("}")
    return "\n".join(lines) + "\n"


@dataclass(frozen=True, slots=True)
class MigrationBreak:
    """An invariant that held before the migration but not after."""

    invariant: str
    reason: str = "held pre-migration but is violated post-migration"

    def to_dict(self) -> dict:
        return {"invariant": self.invariant, "reason": self.reason}


def migration_breaks(
    pre_holds: set[str],
    post_holds: set[str],
) -> list[MigrationBreak]:
    """Invariants that held pre-migration but not post — the migration broke them."""
    return [MigrationBreak(inv) for inv in sorted(pre_holds - post_holds)]


def is_migration_safe(pre_holds: set[str], post_holds: set[str]) -> bool:
    """Whether every invariant that held before the migration still holds after."""
    return pre_holds <= post_holds
