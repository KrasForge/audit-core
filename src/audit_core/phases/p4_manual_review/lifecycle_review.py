"""Phase 4.6 — lifecycle-state review lane.

A protocol's state machine (created → active → paused → settled → closed, or a
vault's request → pending → claimed) is a rich bug surface: a function reachable
in a state it shouldn't be, a state that can be entered but never left (funds
stuck), or a transition with no guard. Phase 1 fingerprints the lifecycle states
and their entry/exit functions (`attack-surface.json` `lifecycle[]`); this turns
that into a ranked manual-review lane.
"""

from __future__ import annotations

import re

from audit_core.models import LifecycleReview, LifecycleReviewItem

PHASE = "lifecycle-review"

_DEFAULT_INVARIANT = {
    "no-exit": (
        "a caller/asset that enters this state can always leave it — there is a "
        "reachable, guarded exit transition (no permanent stuck state)"
    ),
    "unreachable-state": (
        "this state is actually reachable through a guarded entry; if not, the "
        "exit logic is dead code or a misconfiguration"
    ),
    "transition-guard": (
        "every entry/exit transition checks the pre-state and caller authority, "
        "so a function cannot run in a state it does not belong to"
    ),
}

_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _words(text: str) -> set[str]:
    return {w.lower() for w in re.findall(r"[A-Z]?[a-z]{3,}", text)}


def _classify(entry: list[str], exit_: list[str]) -> tuple[str, str]:
    """Return (hazard, severity) from a state's entry/exit function sets."""
    if entry and not exit_:
        return "no-exit", "high"          # can enter, never leave → stuck
    if exit_ and not entry:
        return "unreachable-state", "medium"
    return "transition-guard", "medium"


def _pick_invariant(hazard: str, state: str, candidates: list[str]) -> str:
    tokens = _words(state)
    for inv in candidates:
        if tokens & _words(inv):
            return inv
    return _DEFAULT_INVARIANT.get(hazard, _DEFAULT_INVARIANT["transition-guard"])


def run_lifecycle_review(attack_surface: dict | None) -> dict:
    """Build the lifecycle-state review lane from ``attack-surface.json``.

    Returns a ``LifecycleReview`` payload.
    """
    attack_surface = attack_surface or {}
    states = attack_surface.get("lifecycle") or []
    upstream_inv = [
        i for i in (attack_surface.get("invariants") or []) if isinstance(i, str)
    ]

    items: list[LifecycleReviewItem] = []
    for s in states:
        if not isinstance(s, dict):
            continue
        name = str(s.get("state", "")).strip()
        if not name:
            continue
        entry = [f for f in (s.get("entryFunctions") or []) if isinstance(f, str)]
        exit_ = [f for f in (s.get("exitFunctions") or []) if isinstance(f, str)]
        if not entry and not exit_:
            continue
        hazard, severity = _classify(entry, exit_)
        invariant = _pick_invariant(hazard, name, upstream_inv)
        items.append(LifecycleReviewItem(
            state=name,
            entryFunctions=entry,
            exitFunctions=exit_,
            hazard=hazard,
            invariant=invariant,
            reviewerPrompt=(
                f"In state '{name}' (enter: {', '.join(entry) or '—'}; "
                f"exit: {', '.join(exit_) or '—'}), confirm: {invariant}"
            ),
            severity=severity,
        ))

    items.sort(key=lambda x: (_SEVERITY_RANK.get(x.severity, 3), x.state))
    for i, item in enumerate(items, start=1):
        item.id = f"LC{i:03d}"

    if items:
        highs = sum(1 for x in items if x.severity == "high")
        notes = (
            f"{len(items)} lifecycle state(s) to review ({highs} high); "
            f"hazards: {', '.join(sorted({x.hazard for x in items}))}"
        )
    else:
        notes = "no lifecycle states in the attack surface; nothing to review here"

    result = LifecycleReview(items=items, stateCount=len(states), notes=notes)
    return result.to_dict()
