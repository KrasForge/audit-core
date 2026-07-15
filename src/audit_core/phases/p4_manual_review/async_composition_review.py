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
    and dropping short words."""
    return {w.lower() for w in re.findall(r"[A-Z]?[a-z]{3,}", text)}


def _pick_invariant(hazard: str, pattern: str, candidates: list[str]) -> str:
    """Prefer an upstream invariant that shares a word with the pattern, else the
    hazard's default."""
    tokens = _words(pattern)
    for inv in candidates:
        if tokens & _words(inv):
            return inv
    return _DEFAULT_INVARIANT.get(hazard, _DEFAULT_INVARIANT["ordering"])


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
    attack_surface = attack_surface or {}
    # Coerce each collection to a list up front: ``get(k) or []`` degrades only on
    # a *falsy* value, so a truthy-non-iterable (int/bool from a malformed upstream
    # artefact) would reach ``for x in 5`` and abort the whole lane. (graceful
    # degradation is the contract)
    boundaries_raw = attack_surface.get("asyncBoundaries")
    boundaries = boundaries_raw if isinstance(boundaries_raw, list) else []
    inv_raw = attack_surface.get("invariants")
    upstream_invariants = [
        inv for inv in (inv_raw if isinstance(inv_raw, list) else []) if isinstance(inv, str)
    ]
    lifecycle_raw = attack_surface.get("lifecycle")
    lifecycle_states = [
        s.get("state", "") for s in (lifecycle_raw if isinstance(lifecycle_raw, list) else [])
        if isinstance(s, dict)
    ]

    items: list[AsyncReviewItem] = []
    for b in boundaries:
        if not isinstance(b, dict):
            continue
        pattern = str(b.get("pattern", "")).strip()
        if not pattern:
            continue
        files_raw = b.get("files")
        files = [f for f in (files_raw if isinstance(files_raw, list) else []) if isinstance(f, str)]
        hazard, phase, severity = _classify(pattern)
        # If the pattern gave no phase but the surface has named lifecycle states,
        # fall back to the first state as context.
        if phase == "unknown" and lifecycle_states:
            phase = lifecycle_states[0] or "unknown"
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
