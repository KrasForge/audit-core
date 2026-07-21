"""Phase 4.8 — async-composition review lane.

Async / cross-message composition bugs — request→claim races, callback
reentrancy across protocols, out-of-order message delivery, reads of unsettled
state — are a high-yield class that manual review must target directly. The
signals are computed upstream in Phase 1 (`attack-surface.json` async
boundaries + lifecycle) and Phase 2 (message-lifecycle / OApp-misuse analysis),
but an auditor has no Phase 4 surface listing the concrete sites to inspect.

This pass turns those upstream signals into a ranked review lane: each async
boundary gets its lifecycle phase, the composition hazard it invites, the
invariant that must hold across the async gap, and a reviewer prompt.
"""

from __future__ import annotations

import re
from typing import Any, cast

from audit_core.exploit_chaining import severity_rank
from audit_core.models import AsyncCompositionReview, AsyncReviewItem

PHASE = "async-composition"

# Hazard classification from an async-boundary pattern's keywords, most specific
# first. Each entry: (keywords, hazard, phase, severity).
_HAZARD_RULES: list[tuple[tuple[str, ...], str, str, str]] = [
    (("callback", "receive", "lzreceive", "onflashloan", "hook", "fallback",
      "onerc", "reenter", "_aftertokentransfer"),
     "reentrancy", "callback", "high"),
    (("claim", "redeem", "withdraw", "settle", "finalize", "fulfill"),
     "double-claim", "claim", "high"),
    (("request", "initiate", "deposit", "commit", "enqueue"),
     "double-claim", "request", "medium"),
    (("pending", "queue", "inflight", "unclaimed"),
     "double-claim", "pending", "medium"),
    (("nonce", "sequence", "order", "deadline", "expiry", "ordering"),
     "ordering", "settle", "medium"),
    (("oracle", "price", "snapshot", "read", "view", "quote"),
     "stale-read", "pending", "medium"),
]

_DEFAULT_INVARIANT = {
    "reentrancy": (
        "no state read or written mid-callback is stale — checks-effects-"
        "interactions holds across the async gap"
    ),
    "double-claim": (
        "a request can be claimed at most once, and the claim amount equals the "
        "request amount priced at request time"
    ),
    "ordering": (
        "the outcome does not depend on message/action delivery order (no "
        "reordering, replay, or skipped-step advantage)"
    ),
    "stale-read": (
        "a value read across the gap reflects settled state, not pending / "
        "in-flight state"
    ),
}


def _as_list(value: object) -> list:
    """Coerce a possibly-malformed value into a list, never raising.

    ``None`` / falsy → ``[]``; an existing list is returned unchanged; strings,
    bytes and dicts are treated as scalars (→ ``[]``) so they are not iterated
    character- or key-wise; any other iterable is materialised; a truthy
    non-iterable (e.g. ``"asyncBoundaries": 5``) → ``[]`` instead of aborting the
    lane. (#1922)
    """
    if isinstance(value, list):
        return value
    if value is None or isinstance(value, (str, bytes, dict)):
        return []
    try:
        return list(cast("Any", value))
    except TypeError:
        return []


def _word_starts(pattern: str) -> set[int]:
    """Offsets where a camelCase / snake_case word begins.

    Index 0, any uppercase letter, and any position right after a non-alnum
    separator start a word.  A keyword only counts when it matches at one of
    these — so "read" no longer matches inside "al[read]y", while a keyword may
    still match a word prefix ("claim" → "Claimed") and concatenated keywords
    like "onflashloan"/"lzreceive" still match from the pattern head. (#1105)
    """
    starts = {0}
    for i in range(1, len(pattern)):
        if pattern[i].isupper() or not pattern[i - 1].isalnum():
            starts.add(i)
    return starts


def _classify(pattern: str) -> tuple[str, str, str]:
    """Return (hazard, lifecyclePhase, severity) for an async pattern.

    Keywords match only at camelCase/snake_case word boundaries so a substring
    buried mid-word ("already" → "read") no longer triggers a false hazard.
    """
    low = pattern.lower()
    starts = _word_starts(pattern)
    for keywords, hazard, phase, severity in _HAZARD_RULES:
        for k in keywords:
            start = 0
            while (idx := low.find(k, start)) != -1:
                if idx in starts:
                    return hazard, phase, severity
                start = idx + 1
    return "ordering", "unknown", "medium"


def _words(text: str) -> set[str]:
    """Word tokens, splitting camelCase (``requestWithdraw`` → request, withdraw)
    and dropping short words.

    Also matches all-caps runs (``LZRECEIVE`` → ``lzreceive``, ``PENDING`` →
    ``pending``) so an upper-case boundary pattern or lifecycle state still
    tokenizes instead of vanishing to ``set()`` and never matching an invariant.
    """
    return {w.lower() for w in re.findall(r"[A-Z]{3,}(?![a-z])|[A-Z]?[a-z]{3,}", text)}


def _pick_invariant(hazard: str, pattern: str, candidates: list[str]) -> str:
    """Prefer an upstream invariant that shares a word with the pattern, else the
    hazard's default."""
    tokens = _words(pattern)
    for inv in candidates:
        if tokens & _words(inv):
            return inv
    return _DEFAULT_INVARIANT.get(hazard, _DEFAULT_INVARIANT["ordering"])


def _phase_fallback(pattern: str, lifecycle_states: list[str]) -> str:
    """Lifecycle phase for a boundary the classifier left ``unknown``.

    Borrow a named lifecycle state only when the boundary plausibly relates to
    it — i.e. shares a word token — so the phase is meaningful rather than an
    arbitrary "first state"; otherwise keep the explicit ``unknown`` marker.
    """
    tokens = _words(pattern)
    for state in lifecycle_states:
        if state and tokens & _words(state):
            return state
    return "unknown"


def run_async_composition_review(
    attack_surface: dict | None,
    *,
    threat_model: dict | None = None,
) -> dict:
    """Build the async-composition review lane from upstream artefacts.

    Reads ``attack-surface.json`` (async boundaries + lifecycle + invariants);
    ``threat-model.json`` is accepted for future context but the lane is derived
    from the attack surface. Returns an ``AsyncCompositionReview`` payload.
    """
    if not isinstance(attack_surface, dict):
        attack_surface = {}
    boundaries = _as_list(attack_surface.get("asyncBoundaries"))
    upstream_invariants = [
        inv for inv in _as_list(attack_surface.get("invariants")) if isinstance(inv, str)
    ]
    lifecycle_states = [
        s.get("state", "") for s in _as_list(attack_surface.get("lifecycle"))
        if isinstance(s, dict)
    ]

    items: list[AsyncReviewItem] = []
    for b in boundaries:
        if not isinstance(b, dict):
            continue
        pattern = str(b.get("pattern", "")).strip()
        if not pattern:
            continue
        files = [f for f in _as_list(b.get("files")) if isinstance(f, str)]
        hazard, phase, severity = _classify(pattern)
        # The classifier may leave the phase 'unknown'. Only borrow a named
        # lifecycle state when the boundary plausibly relates to it (shares a
        # word) rather than arbitrarily grabbing the first state; otherwise keep
        # the explicit 'unknown' marker.
        if phase == "unknown":
            phase = _phase_fallback(pattern, lifecycle_states)
        invariant = _pick_invariant(hazard, pattern, upstream_invariants)
        loc = f" in {', '.join(files[:3])}" if files else ""
        items.append(AsyncReviewItem(
            site=pattern,
            files=files,
            lifecyclePhase=phase,
            hazard=hazard,
            invariant=invariant,
            reviewerPrompt=(
                f"At the '{pattern}' boundary{loc}, confirm the {hazard} "
                f"invariant holds: {invariant}"
            ),
            severity=severity,
        ))

    items.sort(key=lambda x: (-severity_rank(x.severity), x.site))
    for i, item in enumerate(items, start=1):
        item.id = f"AC{i:03d}"

    if items:
        highs = sum(1 for x in items if x.severity == "high")
        notes = (
            f"{len(items)} async boundary/boundaries to review ({highs} high); "
            f"hazards: {', '.join(sorted({x.hazard for x in items}))}"
        )
    else:
        notes = "no async boundaries in the attack surface; nothing to review here"

    result = AsyncCompositionReview(
        items=items, boundaryCount=len(boundaries), notes=notes,
    )
    return result.to_dict()
