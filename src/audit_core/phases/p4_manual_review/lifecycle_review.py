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
from pathlib import Path

from audit_core.exploit_chaining import severity_rank
from audit_core.models import LifecycleReview, LifecycleReviewItem

PHASE = "lifecycle-review"

_DEFAULT_INVARIANT = {
    "no-exit": (
        "a caller/asset that enters this state can always leave it: there is a "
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
    "no-transitions": (
        "this state's entry and exit transitions are located in the code (the "
        "fingerprint attached none to it), and each checks the pre-state and "
        "caller authority before transitioning"
    ),
}

# Stems that denote a legitimate end state, where having no exit transition is
# by design rather than a stuck-state bug. Prefix-matched against the *tokens*
# of the state name so "Closed" / "Finalized" match but "Incomplete" does not.
# The previous `\b`-anchored regex searched the lowercased name as one string,
# so every compound name (``PositionClosed``, ``VaultSettled``,
# ``POSITION_CLOSED``) had no word boundary in front of the stem and was forced
# to no-exit/high. (#1106, #2424)
_TERMINAL_STEMS = (
    "clos", "settl", "terminat", "final", "complet", "expir", "cancel",
    "redeem", "matur", "liquidat", "withdrawn", "burned", "destroyed",
    "ended", "retired", "archived",
)

# Phase 1 emits a one-way *pseudo*-state for initialization
# (``Uninitialized → Initialized``): an arrow name describes a transition that
# has an entry and no exit by construction. Classifying it no-exit/high handed
# every target with an ``initialize()`` a deterministic false-positive high and
# told the reviewer to hunt an exit transition that cannot exist. (#2368)
_ONE_WAY_MARKERS = ("→", "->", "=>")

# An in-progress / pending marker. A state that shares a terminal stem but is
# still mid-transition (``RedeemPending``, ``CancelRequested``, ``Finalizing``,
# ``Maturing``, ``RedeemQueue``/``WithdrawQueue``) is NOT a genuine end state —
# classifying it terminal silences the real entry-only, exit-less stuck-fund
# hazard. Such a marker therefore overrides the terminal stem. Genuine
# past-participle end states (``Closed`` / ``Settled`` / ``Burned`` /
# ``Redeemed``) carry no such marker. (#1921)
_IN_PROGRESS_RE = re.compile(
    r"pending|requested|queue|queued|initiated|inflight|processing|awaiting|ing\b",
    re.IGNORECASE,
)


def _as_list(value: object) -> list:
    """Coerce *value* to a list without char-iterating a string or crashing.

    A truthy non-iterable (``"lifecycle": 5``) degrades to an empty list rather
    than blowing up the ``for`` loop that consumes it. (#1921)
    """
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def _as_str_list(value: object) -> list[str]:
    """Coerce *value* to a list of strings; a bare string is one element.

    ``entryFunctions: "open"`` becomes ``["open"]`` rather than being
    char-iterated into ``['o', 'p', 'e', 'n']``; a non-iterable degrades to
    ``[]``. (#1921)
    """
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str)]
    if isinstance(value, tuple):
        return [x for x in value if isinstance(x, str)]
    return []


def _words(text: str) -> set[str]:
    # Match all-caps tokens too (``PENDING``): the prior ``[A-Z]?[a-z]{3,}``
    # returned [] for an all-caps name, so it never matched an upstream
    # invariant and always fell back to the default prose. The ``(?![a-z])``
    # guard stops the greedy all-caps run from stealing the leading capital of a
    # following CamelCase word (``OFTReceive`` → ``{oft, receive}``, not
    # ``{oftr, eceive}``). (#1921)
    return {
        w.lower()
        for w in re.findall(r"[A-Z]{3,}(?![a-z])|[A-Z]?[a-z]{3,}", text)
    }


def _has_terminal_stem(name: str) -> bool:
    """Whether any *token* of *name* starts with a terminal stem.

    Tokenising with ``_words`` (which already splits camelCase, snake_case and
    all-caps runs) is what makes ``PositionClosed`` / ``POSITION_CLOSED`` /
    ``VaultSettled`` match, while a token that merely *contains* a stem
    (``Incomplete``) still does not. (#2424)
    """
    return any(w.startswith(stem) for w in _words(name) for stem in _TERMINAL_STEMS)


def _is_terminal(name: str, explicit: bool) -> bool:
    """Whether a state is an intended end state (no exit is expected).

    An explicit upstream ``terminal`` flag is authoritative, as is a one-way
    ``A → B`` transition pseudo-state, which has no exit by construction
    (#2368). Otherwise a terminal stem (``clos``/``settl``/``redeem``/
    ``final``/…) marks the state terminal *unless* it also carries an
    in-progress marker (``pending``/``requested``/``…ing``) —
    ``RedeemPending`` / ``Finalizing`` are mid-transition states, not end
    states, so they keep their stuck-fund review rather than being
    silenced. (#1921)
    """
    if explicit:
        return True
    if any(marker in name for marker in _ONE_WAY_MARKERS):
        return True
    if not _has_terminal_stem(name):
        return False
    if _IN_PROGRESS_RE.search(name.lower()):
        return False
    return True


def _classify(
    entry: list[str], exit_: list[str], *, terminal: bool = False,
) -> tuple[str, str]:
    """Return (hazard, severity) from a state's entry/exit function sets."""
    if not entry and not exit_:
        # Phase 1 derives enum states with no entry/exit functions attached, so
        # skipping this case dropped 100% of the target's real state machine and
        # left the lane writing "nothing to review here" on an enum-only target
        # while `lifecycle[]` was non-empty. Transitions *unknown* is not
        # transitions *absent*, so surface the state at informational for a
        # manual mapping instead of guessing a hazard from nothing. (#2370)
        return "no-transitions", "informational"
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


def _apply_typed(item: LifecycleReviewItem, answers: dict, *, explicit: bool,
                 entry: list[str], exit_: list[str], name: str,
                 candidates: list[str]) -> None:
    """Fold the four typed answers into *item*; the stem / overlap values stay
    as ``heuristicValue``. (#3901)

    The terminal answer only fills the case no measured signal settles: an
    explicit upstream flag or a one-way ``A → B`` pseudo-state is never asked
    about. A confident hazard label replaces the set-derived one, a confident
    severity level replaces the hazard's default, and a confident invariant
    pick replaces the first word-overlap match.
    """
    from audit_core import jev
    from audit_core.phases.p4_manual_review import jev_review as jr

    rec: dict = {}
    term_heur = _is_terminal(name, explicit)
    # Measured, not judged: an upstream flag, or a one-way pseudo-state that
    # has no exit by construction (#2368). No answer moves either.
    authoritative = explicit or any(m in name for m in _ONE_WAY_MARKERS)
    hazard, severity = item.hazard, item.severity
    a = answers.get("terminal")
    p2 = answers.get("terminalRecord")
    term_state = ""
    if a is not None:
        term_state = jev.noul_state(a)
        rec["terminal"] = a.record(state=term_state, heuristicValue=term_heur)
    elif p2 is not None:
        term_state = str(p2.get("state") or "")
        rec["terminal"] = {**p2, "heuristicValue": term_heur}
    if term_state in ("yes", "no") and not authoritative:
        hazard, severity = _classify(entry, exit_, terminal=term_state == "yes")
    a = answers.get("hazard")
    if a is not None:
        label = jr._label(a)
        rec["hazard"] = a.record(label=label, heuristicValue=item.hazard)
        if label != "unknown" and label != hazard and not (
                authoritative and hazard == "terminal-state"):
            hazard = label
            severity = {"no-exit": "high", "terminal-state": "informational",
                        "no-transitions": "informational"}.get(label, "medium")
    a = answers.get("severity")
    if a is not None:
        sev = jr._level_label(a, jr.SEVERITY_LEVELS)
        rec["severity"] = a.record(label=sev or "unknown", heuristicValue=item.severity)
        if sev:
            severity = sev
    a = answers.get("invariant")
    invariant = item.invariant
    if a is not None:
        label = jr._label(a)
        rec["invariant"] = a.record(label=label, heuristicValue=item.invariant)
        picked = answers.get("inv_labels", {}).get(label)
        if picked:
            invariant = picked
        elif hazard != item.hazard and item.invariant not in candidates:
            invariant = _DEFAULT_INVARIANT.get(hazard, _DEFAULT_INVARIANT["transition-guard"])
    elif hazard != item.hazard and item.invariant not in candidates:
        invariant = _DEFAULT_INVARIANT.get(hazard, _DEFAULT_INVARIANT["transition-guard"])
    item.hazard, item.severity, item.invariant = hazard, severity, invariant
    item.reviewerPrompt = (
        f"In state '{name}' (enter: {', '.join(entry) or 'none'}; "
        f"exit: {', '.join(exit_) or 'none'}), confirm: {invariant}")
    item.jev = rec


def run_lifecycle_review(
    attack_surface: dict | None,
    state_machines: dict | None = None,
    *,
    repo: Path | None = None,
    output_dir: Path | None = None,
) -> dict:
    """Build the lifecycle-state review lane from ``attack-surface.json``.

    ``state_machines`` is ``state-machine-analysis.json``. Its ``nonEnumLifecycles``
    are folded in, because a lifecycle encoded in a sentinel field or a mapping
    commitment never reaches ``attack-surface.lifecycle`` — which is why this lane
    reported "nothing to review here" on a contract with a textbook
    prepared → fulfilled|cancelled machine. (#3309)

    Returns a ``LifecycleReview`` payload.
    """
    if not isinstance(attack_surface, dict):
        attack_surface = {}
    states = list(_as_list(attack_surface.get("lifecycle")))
    states.extend(_states_from_shapes(state_machines))
    upstream_inv = [
        i for i in _as_list(attack_surface.get("invariants")) if isinstance(i, str)
    ]

    items: list[LifecycleReviewItem] = []
    rows: list[dict] = []
    for s in states:
        if not isinstance(s, dict):
            continue
        name = str(s.get("state", "")).strip()
        if not name:
            continue
        entry = _as_str_list(s.get("entryFunctions"))
        exit_ = _as_str_list(s.get("exitFunctions"))
        rows.append({"state": name, "entry": entry, "exit": exit_,
                     "explicit": bool(s.get("terminal"))})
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
                f"In state '{name}' (enter: {', '.join(entry) or 'none'}; "
                f"exit: {', '.join(exit_) or 'none'}), confirm: {invariant}"
            ),
            severity=severity,
        ))

    # Terminal-stem prefixes, five set-derived hazard labels and the first
    # word-overlap invariant (#1106, #2424, #2368) decided every row. With the
    # typed model on, each state with a transition body gets a terminal Noul
    # (row 2.28's, carried from p2 when it already asked), a hazard Choice, a
    # severity Score and an invariant Choice. (#3901)
    from audit_core.phases.p4_manual_review import jev_review

    typed = jev_review.judge_lifecycle(
        repo, rows, upstream_inv, state_machines, output_dir=output_dir)
    for idx, answers in typed.items():
        r = rows[idx]
        _apply_typed(items[idx], answers, explicit=r["explicit"], entry=r["entry"],
                     exit_=r["exit"], name=r["state"], candidates=upstream_inv)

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
        searched = ", ".join(
            str(x) for x in ((state_machines or {}).get("shapesSearched") or [])
        )
        notes = (
            "no lifecycle states found"
            + (f" in any of the shapes searched ({searched})" if searched else
               " in the attack surface")
            + ". This is 'none detected', not 'only one encoding was considered'"
        )

    # Count reviewed states, not raw entries — skipped non-dict / nameless
    # entries must not inflate the count past the number actually reviewed.
    # (#1921; entry/exit-less states are now reviewed rather than skipped, #2370)
    result = LifecycleReview(items=items, stateCount=len(items), notes=notes)
    return result.to_dict()


def _states_from_shapes(state_machines: dict | None) -> list[dict]:
    """Non-enum lifecycles as reviewable states. (#3309)

    Each shape already names the functions that gate entry and the ones that
    complete — exactly the entry/exit pair this lane classifies — so the mapping
    is direct rather than a re-derivation.
    """
    rows = (state_machines or {}).get("nonEnumLifecycles")
    if not isinstance(rows, list):
        return []
    out: list[dict] = []
    for row in rows:
        if not isinstance(row, dict) or not row.get("stateVariable"):
            continue
        out.append({
            "state": f"{row.get('stateVariable')} ({row.get('shape', '')})",
            "entryFunctions": list(row.get("entryGuards") or []),
            "exitFunctions": list(row.get("completingWrites") or []),
            "terminal": False,
            "note": row.get("note", ""),
        })
    return out
