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
    # Only a typed-model answer produces this hazard: no template rule names
    # it, so a keyless run never reaches this entry. (#3904)
    "replay": (
        "an inbound message or signed action is accepted at most once: a "
        "nonce, guid or digest is recorded before its effect and checked on "
        "every delivery"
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


# ── typed-model classification (#3904) ──────────────────────────────────
#
# The six template rows above key on Phase 1's group LABEL, so every bridge
# target got the same hazard, phase and severity whatever its handlers did: a
# bridge whose receiver dedups by guid and one that accepts any replay read
# identically (#2441). With the model on, each boundary is classified from its
# own handler code: a Choice for the hazard, a Choice for the lifecycle phase
# and a Score for the review severity. The template value rides beside each
# answer as ``heuristicValue``; a low-confidence answer keeps it.

#: The hazard vocabulary the model chooses over: the four template hazards,
#: plus ``replay``, which the template could not express.
HAZARD_LABELS: dict[str, str] = {
    "reentrancy": "a callback or handler can re-enter while state is half-applied",
    "double-claim": "a request, epoch or vested amount can be claimed more than once",
    "ordering": "the outcome depends on the order or timing actions are delivered in",
    "stale-read": "a value read across the gap is pending or unsettled",
    "replay": "the same message or signed action can be accepted more than once",
}

#: The lifecycle phases ``AsyncReviewItem.lifecyclePhase`` already uses. The
#: issue spelled them send / relay / receive / settle; the artifact's own
#: vocabulary is kept so a downstream reader sees one set of values.
PHASE_LABELS: dict[str, str] = {
    "request": "the action is initiated or a message is sent",
    "pending": "the action is queued or in flight, not yet settled",
    "callback": "an inbound message or callback is received and handled",
    "claim": "a settled amount is claimed or paid out",
    "settle": "the action is finalised, ordered or expired",
}

SEVERITY_LEVELS: tuple[str, ...] = ("low", "medium", "high")

#: Of the state budget, how much the boundary files' source may take together.
_FILE_BUDGET = 60_000


def _boundary_key(i: int) -> str:
    return f"b{i}"


def boundary_questions(i: int) -> dict:
    """The three questions about boundary *i*. Every boundary shares one request."""
    from audit_core.jev import Choice, Score

    k = _boundary_key(i)
    return {
        f"{k}_hazard": Choice.of(
            f"For async boundary {k} in the state, which composition hazard does "
            f"its handler code actually leave open? Judge from the code, not "
            f"from the boundary's label.",
            {**HAZARD_LABELS, "unknown": "the code does not settle it"}),
        f"{k}_phase": Choice.of(
            f"For async boundary {k}, at which lifecycle phase does that hazard "
            f"bite?", {**PHASE_LABELS, "unknown": "the code does not settle it"}),
        f"{k}_severity": Score(
            f"How severe is the hazard at async boundary {k}, given the guards "
            f"its handler code has?", SEVERITY_LEVELS),
    }


def _handler_bodies(repo: object, edges: list[dict], files: list[str]) -> list[dict]:
    """The send and receive handlers of the message-catalog edges in *files*."""
    from audit_core.jev_state import function_state

    out: list[dict] = []
    for e in edges:
        for side, f_key, l_key in (("send", "srcFile", "srcLine"),
                                   ("receive", "dstFile", "dstLine")):
            rel = str(e.get(f_key) or "")
            try:
                line = int(e.get(l_key) or 0)
            except (TypeError, ValueError):
                line = 0
            if not rel or line <= 0 or not any(
                    rel.endswith(f) or f.endswith(rel) for f in files):
                continue
            st = function_state(cast("Any", repo), rel, line)
            if "function" in st:
                out.append({"side": side, "edge": str(e.get("id") or ""),
                            "file": rel, "name": st.get("name", ""),
                            "function": st["function"]})
    return out


class _Scoped:
    """One boundary's view of the shared request's answers."""

    __slots__ = ("_k", "_r")

    def __init__(self, result: Any, key: str) -> None:
        self._r = result
        self._k = key

    def get(self, name: str) -> Any:
        return self._r.get(f"{self._k}_{name}")


def ask_boundary_questions(
    attack_surface: dict | None,
    *,
    repo: object,
    message_catalog: dict | None = None,
    output_dir: object = None,
) -> dict:
    """``{pattern: answers}`` for every async boundary, from ONE request.

    The shell half of #3904. State: every boundary's template classification,
    its message-catalog edges (2.26) and their send / receive handler bodies,
    and the boundary files' source. Returns ``{}`` with the model off or no
    repo, so the keyless path never reads a file.
    """
    from audit_core import jev
    from audit_core.jev_questions import source_view

    if not jev.enabled() or repo is None or not isinstance(attack_surface, dict):
        return {}
    boundaries = [
        b for b in _as_list(attack_surface.get("asyncBoundaries"))
        if isinstance(b, dict) and str(b.get("pattern", "")).strip()
    ]
    if not boundaries:
        return {}
    edges = [e for e in _as_list((message_catalog or {}).get("edges")) if isinstance(e, dict)]
    all_files = sorted({f for b in boundaries for f in _as_list(b.get("files"))
                        if isinstance(f, str)})
    budget = max(4_000, _FILE_BUDGET // max(1, len(all_files)))
    views: dict[str, dict] = {}
    for rel in all_files:
        v = source_view(cast("Any", repo), rel, budget=budget)
        if "skippedReason" not in v:
            views[rel] = v
    rows: list[dict] = []
    questions: dict = {}
    consumers: dict[str, str] = {}
    for i, b in enumerate(boundaries):
        pattern = str(b["pattern"]).strip()
        files = [f for f in _as_list(b.get("files")) if isinstance(f, str)]
        hazard, phase, severity = _classify(pattern)
        rows.append({
            "boundary": _boundary_key(i), "pattern": pattern, "files": files,
            "templateClassification": {"hazard": hazard, "phase": phase,
                                       "severity": severity},
            "messageEdges": [
                {k: e.get(k) for k in ("id", "srcContract", "srcFunction",
                                       "dstContract", "dstHandler", "payloadShape")}
                for e in edges
                if any(str(e.get(fk) or "").endswith(f) for f in files
                       for fk in ("srcFile", "dstFile"))
            ][:12],
            "handlers": _handler_bodies(repo, edges, files)[:8],
        })
        for name, q in boundary_questions(i).items():
            questions[name] = q
            field_name = name.split("_", 1)[1]
            consumers[name] = (
                f"p4_manual_review/async-composition.json#items[{pattern}]."
                f"{'lifecyclePhase' if field_name == 'phase' else field_name}")
    state = {"boundaries": rows, "sources": views}
    r = jev.ask(state, questions, output_dir=cast("Any", output_dir),
                consumer=consumers, phase="p4")
    if not r:
        return {}
    return {row["pattern"]: _Scoped(r, row["boundary"]) for row in rows}


def apply_boundary_answers(
    hazard: str, phase: str, severity: str, answer: object,
) -> tuple[str, str, str, dict]:
    """``(hazard, phase, severity, record)`` with one boundary's answers. Pure.

    A confident Choice replaces the template label; an unsure one keeps it.
    The Score's most likely level replaces the template severity, which only
    orders this lane. Every answer is recorded with the template value as
    ``heuristicValue``. With no answer, the inputs come back unchanged.
    """
    from audit_core import jev

    get = getattr(answer, "get", None)
    if get is None:
        return hazard, phase, severity, {}
    record: dict = {}
    a = get("hazard")
    if a is not None:
        record["hazard"] = a.record(heuristicValue=hazard)
        label = jev.choice_label(a)
        if label in HAZARD_LABELS:
            hazard = label
    b = get("phase")
    if b is not None:
        record["lifecyclePhase"] = b.record(heuristicValue=phase)
        label = jev.choice_label(b)
        if label in PHASE_LABELS:
            phase = label
    c = get("severity")
    if c is not None:
        record["severity"] = c.record(heuristicValue=severity)
        if 0 <= c.level < len(SEVERITY_LEVELS):
            severity = SEVERITY_LEVELS[c.level]
    return hazard, phase, severity, record


def run_async_composition_review(
    attack_surface: dict | None,
    *,
    threat_model: dict | None = None,
    jev_answers: dict | None = None,
) -> dict:
    """Build the async-composition review lane from upstream artefacts.

    The boundaries come from ``attack-surface.json`` (async boundaries +
    lifecycle + invariants); ``threat-model.json`` contributes its flow
    postconditions as further invariant candidates — p1's own invariants still
    win where both match. (#2480) Returns an ``AsyncCompositionReview`` payload.

    *jev_answers* is :func:`ask_boundary_questions`' output, keyed by boundary
    pattern. Empty (the model off) leaves today's classification. (#3904)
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
        hazard, phase, severity, jev_record = apply_boundary_answers(
            hazard, phase, severity, (jev_answers or {}).get(pattern))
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
            jev=jev_record,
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
