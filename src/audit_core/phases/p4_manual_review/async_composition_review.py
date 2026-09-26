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
from pathlib import Path
from typing import Any, cast

from audit_core import jev
from audit_core.exploit_chaining import severity_rank
from audit_core.jev import Choice, Score
from audit_core.models import AsyncCompositionReview, AsyncReviewItem
from audit_core.phases.p4_manual_review.jev_support import (
    land,
    level_label,
    output_root,
    record_skips,
)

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
    repo: Path | None = None,
    output_dir: Path | None = None,
    message_catalog: dict | None = None,
) -> dict:
    """Build the async-composition review lane from upstream artefacts.

    The boundaries come from ``attack-surface.json`` (async boundaries +
    lifecycle + invariants); ``threat-model.json`` contributes its flow
    postconditions as further invariant candidates — p1's own invariants still
    win where both match. (#2480) Returns an ``AsyncCompositionReview`` payload.

    *repo* and *output_dir* (the audit-output root, or the p4 directory) turn on
    the typed-model pass (Jev 4.12): the hazard, phase and severity of every
    boundary are asked over the boundary's handler bodies and the p2
    *message_catalog* edges that touch its files. Without ``TYPESAFE_API_KEY``
    nothing changes. (#3904)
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
    ).to_dict()
    if repo is not None and result["items"] and jev.enabled():
        _ask_model(result, repo, output_dir, message_catalog)
    return result


# ── Jev 4.12: hazard, phase and severity per boundary, from the handlers ────
#
# Every classification above keys on the boundary's *name*: one of six fixed
# p1 group labels, each mapped to one hard-coded (hazard, phase, severity). So
# every bridge target got byte-identical rows whatever its code did (#2441) —
# a bridge whose handler consumes a nonce and one whose handler checks nothing
# read the same. The model is asked about the handler code instead, and its
# answers land in the same three fields with the label's values kept beside
# them as ``heuristicValue``. (#3904)

#: Confidence the hazard / phase Choices must clear to replace the label's
#: value; below it the heuristic stands and the answer is recorded unapplied.
#: A provisional default until measured on bugbench (docs/jev-integration.md
#: §2.7). (#3904)
HAZARD_CONFIDENCE = jev.DEFAULT_CHOICE_CONFIDENCE

#: The hazard vocabulary: the four the heuristic emits, plus ``replay``. An
#: inbound message with no nonce / id consumption is the distinction #2441
#: could not draw, and the ``reentrancy`` label every bridge got hid it.
HAZARDS: dict[str, str] = {
    "reentrancy": "re-entry from a callback or handler observes or corrupts half-applied state",
    "double-claim": "one request, epoch or vesting amount can be claimed or paid more than once",
    "ordering": "the outcome depends on delivery or execution order, a delay, or a skipped step",
    "stale-read": "a value read across the gap reflects pending or in-flight state, not settled state",
    "replay": "the same message or signature can be delivered or executed again (no nonce or id consumed)",
}

#: Lifecycle phases: the heuristic's own, plus the three message-passing ones.
PHASES: dict[str, str] = {
    "request": "the user initiates the async action (request, deposit, propose, commit)",
    "pending": "the action is queued or in flight",
    "claim": "the user collects the result (claim, withdraw, release, accept)",
    "settle": "the protocol settles an epoch, round or batch",
    "callback": "an external contract calls back into this one",
    "send": "this contract sends a cross-domain message",
    "relay": "a relayer or endpoint delivers the message",
    "receive": "this contract handles an inbound message",
}

#: Severity rungs, lowest first. The Score's most probable rung is the severity.
SEVERITY_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")

#: Handler bodies carried per boundary, and the name fragments that pick them.
_MAX_HANDLERS = 4
_HANDLER_NAME_RE = re.compile(
    r"receive|send|relay|message|execute|claim|request|withdraw|redeem|queue|"
    r"settle|finali[sz]e|fulfil|propose|accept|release|vest|callback|hook|"
    r"onflashloan|transferownership", re.I)


def _handler_bodies(repo: Path, files: list[str], edges: list[dict]) -> list[dict]:
    """The send- and receive-side handler bodies of one boundary. Never raises.

    The p2 message-catalog edges name the exact send site and inbound handler,
    so they go first; then the functions in the boundary's files whose names
    mark them as one side of the gap. Capped by count, never truncated: a body
    is whole or absent.
    """
    from audit_core.jev_state import function_body, functions

    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    texts: dict[str, str] = {}

    def text_of(rel: str) -> str:
        if rel not in texts:
            try:
                texts[rel] = (Path(repo) / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                texts[rel] = ""
        return texts[rel]

    def add(rel: str, text: str, fn: dict | None) -> None:
        if fn is None or len(out) >= _MAX_HANDLERS:
            return
        key = (rel, str(fn.get("name")))
        if key in seen:
            return
        seen.add(key)
        out.append({"file": rel, "name": fn["name"], "line": fn["line"],
                    "function": text[fn["start"]:fn["end"]]})

    for e in edges:
        for f_key, n_key in (("srcFile", "srcFunction"), ("dstFile", "dstHandler")):
            rel, name = str(e.get(f_key) or ""), str(e.get(n_key) or "")
            if rel and name and not name.startswith("("):
                text = text_of(rel)
                add(rel, text, function_body(text, name) if text else None)
    for rel in files[:3]:
        text = text_of(rel)
        for fn in functions(text) if text else []:
            if fn["kind"] == "function" and _HANDLER_NAME_RE.search(fn["name"] or ""):
                add(rel, text, fn)
    return out


def async_state(repo: Path, items: list[dict], message_catalog: dict | None) -> dict:
    """The one state every boundary of a target is asked over (reads source)."""
    edges = [e for e in _as_list((message_catalog or {}).get("edges")) if isinstance(e, dict)]
    boundaries = []
    for it in items:
        files = [f for f in _as_list(it.get("files")) if isinstance(f, str)]
        near = [e for e in edges
                if str(e.get("srcFile") or "") in files or str(e.get("dstFile") or "") in files]
        boundaries.append({
            "id": it.get("id"),
            "site": it.get("site"),
            "files": files,
            "handlers": _handler_bodies(repo, files, near),
            "messageEdges": [
                {k: e.get(k) for k in ("id", "srcContract", "srcFunction", "dstContract",
                                       "dstHandler", "payloadShape", "ordered",
                                       "replayProtected", "peerAuthenticated", "notes")
                 if k in e}
                for e in near[:6]
            ],
        })
    return {"boundaries": boundaries}


def async_questions(items: list[dict]) -> dict[str, jev.Question]:
    """Three questions per boundary, keyed ``<id>.hazard|phase|severity``."""
    qs: dict[str, jev.Question] = {}
    for it in items:
        bid = str(it.get("id") or "")
        where = f"boundary {bid} ({it.get('site', '')})"
        qs[f"{bid}.hazard"] = Choice(
            f"Judged from the handler code of {where}, which composition hazard does "
            f"this async boundary actually invite? Read the checks the handlers "
            f"perform (nonce or id consumption, checks-effects-interactions order, "
            f"trusted-sender checks), not the boundary's name.", HAZARDS)
        qs[f"{bid}.phase"] = Choice(
            f"At which lifecycle phase of {where} does that hazard bite?", PHASES)
        qs[f"{bid}.severity"] = Score(
            f"How severe is that hazard at {where}, given the value the handlers "
            f"move and the guards they already have?", SEVERITY_LEVELS)
    return qs


def apply_async_answers(result: dict, answers: dict | None) -> None:
    """Fold the 4.12 answers onto the review items. Pure (mutates *result*).

    A Choice replaces the heuristic value only at :data:`HAZARD_CONFIDENCE`;
    below it the answer is recorded unapplied. The severity Score always feeds
    ``severity``: it orders the lane, and the label's severity was a template
    prior, not a reading of this code. Every field keeps the heuristic beside it
    as ``heuristicValue``. Items are re-ranked by the new severity and keep
    their ids, so each decision's ``consumer`` still names its row.
    """
    if not answers:
        return
    items = [it for it in _as_list(result.get("items")) if isinstance(it, dict)]
    for it in items:
        bid = str(it.get("id") or "")
        old_hazard = it.get("hazard")
        haz = answers.get(f"{bid}.hazard")
        if haz is not None:
            label = haz.label(HAZARD_CONFIDENCE)
            land(it, "hazard", haz, label, applied=label != "unknown")
        ph = answers.get(f"{bid}.phase")
        if ph is not None:
            label = ph.label(HAZARD_CONFIDENCE)
            land(it, "lifecyclePhase", ph, label, applied=label != "unknown")
        sev = answers.get(f"{bid}.severity")
        if sev is not None:
            land(it, "severity", sev, level_label(sev, SEVERITY_LEVELS), applied=True)
        if it.get("hazard") != old_hazard:
            files = [f for f in _as_list(it.get("files")) if isinstance(f, str)]
            loc = f" in {', '.join(files[:3])}" if files else ""
            it["reviewerPrompt"] = (
                f"At the '{it.get('site', '')}' boundary{loc}, confirm the "
                f"{it['hazard']} invariant holds: {it.get('invariant', '')}"
            )
    items.sort(key=lambda x: (-severity_rank(str(x.get("severity") or "")),
                              str(x.get("site") or "")))
    result["items"] = items
    highs = sum(1 for x in items if x.get("severity") in ("high", "critical"))
    result["notes"] = (
        f"{len(items)} async boundary/boundaries to review ({highs} high or critical); "
        f"hazards: {', '.join(sorted({str(x.get('hazard')) for x in items}))}"
    )


def _ask_model(result: dict, repo: Path, output_dir: Path | None,
               message_catalog: dict | None) -> None:
    """The shell: ONE request carrying every boundary's three questions."""
    items = [it for it in result["items"] if isinstance(it, dict)]
    state = async_state(Path(repo), items, message_catalog)
    where = "p4_manual_review/async-composition.json#items"
    with jev.session(output_root(output_dir), phase="p4") as js:
        res = js.ask(state, async_questions(items), consumers={
            f"{it['id']}.{q}": f"{where}[{it['id']}].{f}"
            for it in items
            for q, f in (("hazard", "hazard"), ("phase", "lifecyclePhase"),
                         ("severity", "severity"))
        })
    if res.answers is None:
        record_skips(result, [res.skippedReason])
        return
    apply_async_answers(result, res.answers)
