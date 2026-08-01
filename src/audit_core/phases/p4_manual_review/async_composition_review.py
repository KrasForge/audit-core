"""Phase 4.8 — async-composition review lane.

Async / cross-message composition bugs — request→claim races, callback
reentrancy across protocols, out-of-order message delivery, reads of unsettled
state — are a high-yield class that manual review must target directly. The
sites themselves come from Phase 1 (`attack-surface.json` async boundaries +
lifecycle + invariants); Phase 2's `threat-model.json` contributes its flow
postconditions as invariant candidates. The header used to claim the lane also
folded in Phase 2's message-lifecycle / OApp-misuse analyses — it does not read
either artefact, and that overstated the lane's inputs. (#2480)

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

# Phase 1's `build_async_boundaries` emits six *fixed group labels* and throws
# away the identifiers it matched, so the keyword rules above — written for real
# Solidity names — never see an `lzReceive` / `onFlashLoan` token. In the real
# pipeline the `reentrancy` rule was therefore unreachable and four of the six
# labels fell through to the generic ordering/unknown/medium default, giving
# every bridge and governance protocol byte-identical output. The labels are
# classified explicitly instead, each with the hazard its group actually
# invites and its own invariant. Entry: label → (hazard, phase, severity,
# invariant). (#2441)
_PIPELINE_LABELS: dict[str, tuple[str, str, str, str]] = {
    # requestWithdraw / queueWithdraw → claimWithdraw: value is promised in one
    # transaction and paid out in another.
    "withdrawal-queue": (
        "double-claim", "claim", "high",
        "a queued withdrawal is claimable exactly once, for the amount priced "
        "at request time, and it cannot be re-claimed or re-priced on claim",
    ),
    # Anchored on the inbound handlers the group matches (lzReceive /
    # ccipReceive / receiveMessage / relayMessage): an untrusted relayer
    # re-enters the protocol with an attacker-chosen payload.
    "bridge-message": (
        "reentrancy", "callback", "high",
        "an inbound message is executed once, only from the trusted endpoint / "
        "remote, and re-entry from the handler cannot observe or corrupt "
        "half-applied state",
    ),
    # Accrual settled per epoch/round: the hazard is claiming one epoch twice or
    # claiming across the settlement boundary.
    "epoch-settlement": (
        "double-claim", "settle", "high",
        "an epoch's accrual is settled and claimed exactly once, and a claim "
        "spanning the settlement boundary is credited to a single epoch",
    ),
    # propose → queue → execute across a timelock delay.
    "governance-proposal": (
        "ordering", "pending", "medium",
        "a queued proposal executes only after its delay, only once, and its "
        "effect does not depend on state read at proposal time",
    ),
    # Time, not a message, is the async gap here.
    "vesting-cliff": (
        "double-claim", "claim", "medium",
        "released never exceeds vested and only ever increases. Nothing is "
        "releasable before the cliff and no amount is released twice",
    ),
    # transferOwnership → acceptOwnership: an offer left open across blocks.
    "two-step-ownership": (
        "ordering", "pending", "medium",
        "only the currently-nominated owner can accept, and a superseded or "
        "cancelled nomination can never be accepted afterwards",
    ),
}

_DEFAULT_INVARIANT = {
    "reentrancy": (
        "no state read or written mid-callback is stale, and checks-effects-"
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


def _label_rule(pattern: str) -> tuple[str, str, str, str] | None:
    """The explicit rule for one of Phase 1's six fixed boundary labels, if any.

    Matched exactly (not by keyword) — these are group labels emitted verbatim
    by `build_async_boundaries`, not source identifiers. (#2441)
    """
    return _PIPELINE_LABELS.get(pattern.strip().lower())


def _classify(pattern: str) -> tuple[str, str, str]:
    """Return (hazard, lifecyclePhase, severity) for an async pattern.

    A Phase-1 group label is classified by its explicit rule; otherwise keywords
    match only at camelCase/snake_case word boundaries so a substring buried
    mid-word ("already" → "read") no longer triggers a false hazard.
    """
    rule = _label_rule(pattern)
    if rule is not None:
        hazard, phase, severity, _ = rule
        return hazard, phase, severity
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


def _pick_invariant(
    hazard: str, pattern: str, candidates: list[str], default: str = "",
) -> str:
    """Prefer an upstream invariant that shares a word with the pattern.

    Falling back to ``default`` — the boundary label's own invariant — before
    the hazard's generic text, so a recognised Phase-1 label never ships the
    boilerplate line. (#2441)
    """
    tokens = _words(pattern)
    for inv in candidates:
        if tokens & _words(inv):
            return inv
    return default or _DEFAULT_INVARIANT.get(hazard, _DEFAULT_INVARIANT["ordering"])


def _flow_postconditions(threat_model: dict | None) -> list[str]:
    """Invariant-shaped statements harvested from ``threat-model.json``.

    Only ``flowSpecs[].postconditions`` are read: a postcondition is by
    construction something that must hold once a flow completes, which is
    exactly what an async boundary has to preserve across the gap. The rest of
    the threat model (risks, hypotheses, attack trees) records *suspicions*, so
    it is left out rather than dressed up as an invariant. (#2480)
    """
    if not isinstance(threat_model, dict):
        return []
    out: list[str] = []
    for spec in _as_list(threat_model.get("flowSpecs")):
        if not isinstance(spec, dict):
            continue
        for post in _as_list(spec.get("postconditions")):
            if isinstance(post, str) and post.strip():
                out.append(post.strip())
    return out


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

    The boundaries come from ``attack-surface.json`` (async boundaries +
    lifecycle + invariants); ``threat-model.json`` contributes its flow
    postconditions as further invariant candidates — p1's own invariants still
    win where both match. (#2480) Returns an ``AsyncCompositionReview`` payload.
    """
    if not isinstance(attack_surface, dict):
        attack_surface = {}
    boundaries = _as_list(attack_surface.get("asyncBoundaries"))
    upstream_invariants = [
        inv for inv in _as_list(attack_surface.get("invariants")) if isinstance(inv, str)
    ]
    upstream_invariants += _flow_postconditions(threat_model)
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
        label = _label_rule(pattern)
        invariant = _pick_invariant(
            hazard, pattern, upstream_invariants, label[3] if label else "",
        )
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
