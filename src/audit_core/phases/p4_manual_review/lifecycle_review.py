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

from audit_core.exploit_chaining import severity_rank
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
    "terminal-state": (
        "this is an intended end state; confirm the lack of an exit is by design "
        "and no assets remain locked once it is reached"
    ),
}

# Names that denote a legitimate end state, where having no exit transition is
# by design rather than a stuck-state bug. Word-start prefixes so "Closed" /
# "Finalized" match but "Incomplete" does not. (#1106)
_TERMINAL_STATE_RE = re.compile(
    r"\b(clos|settl|terminat|final|complet|expir|cancel|redeem|matur|"
    r"liquidat|withdrawn|burned|destroyed|ended|retired|archived)\w*",
)

# An *in-progress* marker overrides a terminal-looking stem: a terminal prefix
# like "redeem"/"cancel"/"final" also prefix-matches the request/pending states
# ``RedeemPending``, ``CancelRequested``, ``Finalizing`` — which are entry-only,
# exit-less, and therefore exactly the stuck-state hazard the lane must surface,
# not "informational" end states. Terminal states are past-participles (Closed,
# Settled, Burned, …) and never carry these markers, so this only demotes the
# false positives. (#1106)
_IN_PROGRESS_RE = re.compile(
    r"pending|requested|queued|initiated|in.?flight|processing|ing\b",
)


def _words(text: str) -> set[str]:
    return {w.lower() for w in re.findall(r"[A-Z]?[a-z]{3,}", text)}


def _as_str_list(value: object) -> list[str]:
    """Coerce a JSON field to a list of strings, tolerating malformed shapes.

    A bare string becomes a single-element list (``"open"`` → ``["open"]``, not
    the per-character ``['o','p','e','n']``); a truthy non-list/str value (int,
    bool, dict) degrades to ``[]`` instead of aborting the whole lane on a
    ``for x in 5`` — the framework's graceful-degradation contract.
    """
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [f for f in value if isinstance(f, str)]
    return []


def _is_terminal(name: str, explicit: bool) -> bool:
    """Whether a state is an intended end state (no exit is expected)."""
    if explicit:
        return True
    low = name.lower()
    if _IN_PROGRESS_RE.search(low):
        return False
    return bool(_TERMINAL_STATE_RE.search(low))


def _classify(
    entry: list[str], exit_: list[str], *, terminal: bool = False,
) -> tuple[str, str]:
    """Return (hazard, severity) from a state's entry/exit function sets."""
    if entry and not exit_:
        # A terminal end state (closed/settled/…) legitimately has no exit, so
        # don't force it to no-exit/high and inflate the stuck-state count. (#1106)
        if terminal:
            return "terminal-state", "informational"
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
    states = attack_surface.get("lifecycle")
    if not isinstance(states, list):
        states = []
    upstream_raw = attack_surface.get("invariants")
    upstream_inv = [
        i for i in (upstream_raw if isinstance(upstream_raw, list) else []) if isinstance(i, str)
    ]

    items: list[LifecycleReviewItem] = []
    for s in states:
        if not isinstance(s, dict):
            continue
        name = str(s.get("state", "")).strip()
        if not name:
            continue
        entry = _as_str_list(s.get("entryFunctions"))
        exit_ = _as_str_list(s.get("exitFunctions"))
        if not entry and not exit_:
            continue
        terminal = _is_terminal(name, bool(s.get("terminal")))
        hazard, severity = _classify(entry, exit_, terminal=terminal)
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

    items.sort(key=lambda x: (-severity_rank(x.severity), x.state))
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
