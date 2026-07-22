"""Minimal-privilege set — role/permission minimization (ASP) (#2091).

p1/p4 map roles → privileges → the value/upgrade paths they touch. Deciding
*which privileges are over-broad* — the minimal role assignment that still admits
every legitimate action but closes the escalation paths — is an optimization, done
by eye today. This is the pure-Python solver: from the actions each role must
perform (and the privileges each needs), compute the minimal privilege set, the
over-broad grants to drop, and specifically which escalation-enabling privileges
can be removed without breaking a legitimate action.

A single role's minimization is exact (the needed set is the union of its
legitimate actions' requirements); clingo generalises it to a joint,
separation-of-duty-constrained assignment across roles when present.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PrivilegeResult:
    """The minimization for one role."""

    role: str
    needed: frozenset[str]
    granted: frozenset[str]
    over_broad: frozenset[str]
    removable_escalation: frozenset[str]

    @property
    def is_least_privilege(self) -> bool:
        return not self.over_broad

    def to_dict(self) -> dict:
        return {
            "role": self.role,
            "needed": sorted(self.needed),
            "granted": sorted(self.granted),
            "overBroad": sorted(self.over_broad),
            "removableEscalation": sorted(self.removable_escalation),
            "isLeastPrivilege": self.is_least_privilege,
        }


def minimize_role(
    role: str,
    actions: dict[str, set[str]],
    granted: set[str],
    *,
    escalation: set[str] | None = None,
) -> PrivilegeResult:
    """Minimize *role*'s privileges.

    *actions* maps each **legitimate** action the role must keep performing to the
    privileges it requires. ``needed`` is their union — the least-privilege grant.
    ``over_broad`` is the granted-but-unneeded set; ``removable_escalation`` are
    the escalation-enabling privileges among those (the highest-value removals).
    """
    escalation = escalation or set()
    needed: set[str] = set().union(*actions.values()) if actions else set()
    over_broad = set(granted) - needed
    removable_escalation = over_broad & escalation
    return PrivilegeResult(
        role=role,
        needed=frozenset(needed),
        granted=frozenset(granted),
        over_broad=frozenset(over_broad),
        removable_escalation=frozenset(removable_escalation),
    )


def minimize_all(
    roles: dict[str, dict],
    *,
    escalation: set[str] | None = None,
) -> list[PrivilegeResult]:
    """Minimize every role.

    *roles* maps ``role -> {"actions": {action: [priv...]}, "granted": [priv...]}``.
    """
    out: list[PrivilegeResult] = []
    for role, spec in roles.items():
        actions = {a: set(ps) for a, ps in (spec.get("actions") or {}).items()}
        granted = set(spec.get("granted") or [])
        out.append(minimize_role(role, actions, granted, escalation=escalation))
    return out
