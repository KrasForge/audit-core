"""
Phase 0.8 — Rules of Engagement & Legal Logistics

Captures the legal/access framework for an engagement (NDA, disclosure policy,
safe harbor, testnet-vs-mainnet permission, RPC/infra access) and gates
technical work on it. Emits ``engagement-terms.json``.

Written for the private-client shape, but a public program (a bug bounty or an
audit contest) runs through the same capture and has no NDA to sign, so the NDA
blocker is conditional on the engagement class the same way safe harbor is
conditional on mainnet writes.

The capture itself is human-supplied (fill at kickoff); this module builds the
structured scaffold seeded from scope, merges any supplied answers, and computes
the **RoE gate** — the decision that blocks touching live/privileged systems
until terms are signed and safe-harbor scope is confirmed.
"""

from __future__ import annotations

from dataclasses import fields, is_dataclass
from pathlib import Path

from audit_core.models import EngagementTerms
from audit_core.runner import log

PHASE = "0.8"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _as_dict(value: object) -> dict:
    """Coerce an untrusted JSON value to a dict — ``{}`` for null/non-object.

    ``dict.get(k, default)`` only covers an *absent* key: ``{"engagement": null}``
    returns ``None`` and the next ``.get`` raises. The sibling p0.9 module
    documents the same three coercers. (#2626)
    """
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list:
    """Coerce an untrusted JSON value to a list — ``[]`` for null/non-array."""
    return value if isinstance(value, list) else []


# Textual spellings of a boolean a human plausibly types into a yes/no kickoff
# questionnaire, or that survive a YAML/CSV → JSON conversion. Anything outside
# this map ("pending", "not yet", "TBD") is *not* a boolean and must be rejected
# rather than guessed at. (#2629, #2635)
_TRUE_WORDS = frozenset({"true", "yes", "y", "1", "signed"})
_FALSE_WORDS = frozenset({"false", "no", "n", "0", "", "none", "n/a"})


def _coerce_leaf(field: str, current: object, value: object) -> tuple[object, str]:
    """Validate an untrusted leaf against the field's runtime type.

    Returns ``(accepted_value, rejection)`` — an empty rejection means the value
    was accepted. Writing a non-boolean scalar straight into a boolean field made
    a human-filled ``"no"`` / ``"pending"`` truthy, so ``compute_roe_gate``
    returned ``roeGate="pass"`` with nothing signed: the gate failed *open* on
    exactly the input it exists to read, and intake's blocking "signed terms"
    item then greenlit starting the clock. (#2629, #2635)
    """
    if isinstance(current, bool):
        if isinstance(value, bool):
            return value, ""
        if isinstance(value, str):
            word = value.strip().lower()
            if word in _TRUE_WORDS:
                _log(f"coerced '{field}'='{value}' to True")
                return True, ""
            if word in _FALSE_WORDS:
                _log(f"coerced '{field}'='{value}' to False")
                return False, ""
        return current, (
            f"'{field}' is not a boolean ({value!r}); kept the safe default "
            f"{current!r}. Fill it with true/false")
    if isinstance(current, list):
        if isinstance(value, list):
            return value, ""
        return current, (
            f"'{field}' must be a list, got {type(value).__name__}; ignored")
    if isinstance(current, str):
        if isinstance(value, str):
            return value, ""
        return current, (
            f"'{field}' must be a string, got {type(value).__name__}; ignored")
    if isinstance(current, int) and not isinstance(value, bool):
        if isinstance(value, int):
            return value, ""
        return current, (
            f"'{field}' must be a number, got {type(value).__name__}; ignored")
    return value, ""


def _merge(obj: object, data: dict, rejections: list[str] | None = None) -> list[str]:
    """Shallow-merge a plain dict into a (possibly nested) dataclass in place.

    Returns the list of rejected leaves. A silently-coerced gate value is worse
    than a rejected one, so a type mismatch keeps the dataclass default and is
    surfaced to the auditor rather than written through. (#2635)
    """
    out = rejections if rejections is not None else []
    if not is_dataclass(obj) or not isinstance(data, dict):
        return out
    valid = {f.name for f in fields(obj)}
    for key, value in data.items():
        if key not in valid:
            continue
        current = getattr(obj, key)
        if is_dataclass(current):
            # A nested dataclass may only be merged from a dict. Refuse to
            # clobber it with a scalar — malformed input (e.g. "nda": "yes")
            # would otherwise replace the sub-structure with a string and make
            # compute_roe_gate throw AttributeError on terms.nda.signed. (#897)
            if isinstance(value, dict):
                _merge(current, value, out)
            else:
                _log(f"ignoring scalar override for nested field '{key}'")
                out.append(
                    f"'{key}' must be an object, got {type(value).__name__}; "
                    f"ignored")
        else:
            accepted, rejection = _coerce_leaf(key, current, value)
            if rejection:
                _log(f"rejected {rejection}")
                out.append(rejection)
            else:
                setattr(obj, key, accepted)
    return out


#: ``scope.engagement.type`` values that name a PUBLIC program — one whose
#: findings are submitted through a public platform, whose scope is published,
#: and which therefore has no NDA to sign. Matched after lowercasing and folding
#: ``-``/space to ``_``, so "bug bounty" and "bug-bounty" both land here.
_PUBLIC_ENGAGEMENT_TYPES = frozenset({
    "bug_bounty", "bounty", "public_bounty", "contest", "audit_contest",
    "competition", "public",
})

#: ``scope.engagement.platform`` slugs (the ones `detect_platform` emits) that
#: are public programs. "private" is deliberately absent — it is the one slug in
#: `PLATFORM_ALIASES` that names a client engagement, where the NDA blocker is
#: correct and load-bearing.
_PUBLIC_PLATFORMS = frozenset({
    "code4rena", "cantina", "codehawks", "sherlock", "immunefi",
    "hackenproof", "hats", "secure3",
    # Remedy (r.xyz) programs are public bug bounties, same as the rest of this
    # set — added with the slug so recognising the platform cannot make the NDA
    # blocker fire on a program that has no NDA. (#3742)
    "remedy",
})

_DISCLOSURE_POLICIES = frozenset({"coordinated", "immediate", "embargoed"})


def _valid_disclosure_policy(value: object) -> bool:
    """Whether the captured policy names one of the supported policy classes."""
    if not isinstance(value, str):
        return False
    text = value.strip().lower()
    return any(text == p or text.startswith(p + " ") for p in _DISCLOSURE_POLICIES)


def _norm_engagement_word(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().lower().replace("-", "_").replace(" ", "_")


def _public_program(scope: dict) -> str:
    """Name the public-program signal in *scope*, or ``""`` for a private one.

    Returns the human-readable reason ("engagement.type=bug_bounty") so the
    waiver can be written into the artefact rather than applied invisibly.
    """
    eng = _as_dict(scope.get("engagement"))
    etype = _norm_engagement_word(eng.get("type"))
    if etype in _PUBLIC_ENGAGEMENT_TYPES:
        return f"engagement.type={etype}"
    platform = _norm_engagement_word(eng.get("platform"))
    if platform in _PUBLIC_PLATFORMS:
        return f"engagement.platform={platform}"
    # `engagement_source` writes the detected slug into `source.platform` and
    # only back-fills `engagement.platform` when that key is unset, so a scope
    # assembled by another path can carry the signal in `source` alone.
    src_platform = _norm_engagement_word(
        _as_dict(scope.get("source")).get("platform"))
    if src_platform in _PUBLIC_PLATFORMS:
        return f"source.platform={src_platform}"
    return ""


def compute_roe_gate(terms: EngagementTerms) -> tuple[str, list[str]]:
    """Return (gate, blockingGaps). Gate is 'pass' only when nothing blocks.

    Fork-based and source-only review may proceed under a signed NDA; anything
    touching mainnet state waits for explicit written permission and a
    scope-matched safe harbor (docs 0.8 §8.4).
    """
    gaps: list[str] = []
    if not terms.signedBeforeTechnicalWork:
        gaps.append("terms not signed before technical work "
                    "(signedBeforeTechnicalWork=false)")
    # The NDA is only a blocker where one exists to sign. A public bug bounty
    # or audit contest has none by construction, so an unconditional check made
    # this gate unsatisfiable for that entire engagement class — see
    # `EngagementTerms.ndaRequired` and `_public_program`. (#3697)
    if terms.ndaRequired and not terms.nda.signed:
        gaps.append("NDA not signed")
    if not _valid_disclosure_policy(terms.disclosure.policy):
        gaps.append(
            "disclosure policy must be coordinated, immediate, or embargoed")
    if not terms.disclosure.securityContact:
        gaps.append("no named security contact for escalation")
    # Safe harbor is only a blocker when mainnet writes are permitted — a
    # scope mismatch there is worse than no safe harbor (false confidence).
    if terms.testing.mainnetWritesPermitted:
        if not terms.safeHarbor.exists:
            gaps.append("mainnet writes permitted but no safe harbor")
        elif not terms.safeHarbor.scopeMatchesEngagement:
            gaps.append("safe-harbor scope does not match the engagement")
        if not terms.escalationPath:
            gaps.append("mainnet permitted but no live-Critical escalation path")
    gate = "pass" if not gaps else "fail"
    return gate, gaps


def run_engagement_terms(
    scope: dict,
    terms_input: dict | None = None,
    effort: dict | None = None,
    intake: dict | None = None,
    *,
    output_dir: Path | None = None,
) -> EngagementTerms:
    """Build engagement-terms.json: seed → merge answers → compute RoE gate."""
    _log("starting rules-of-engagement capture")
    terms = EngagementTerms()

    # Every upstream artefact here is untrusted JSON: a present-but-null key,
    # a bare array, or a scalar all reach this function and defeated the
    # `.get(k, default)` defaults with an unhandled AttributeError. (#2626)
    scope = _as_dict(scope)
    effort = _as_dict(effort)
    intake = _as_dict(intake)

    # Seed from scope: client + authorized contacts hint.
    eng = _as_dict(scope.get("engagement"))
    if eng.get("client"):
        terms.notes = f"client: {eng['client']}"
    for contact in _as_list(
            _as_dict(intake.get("questionnaire")).get("authorizedContacts")):
        if contact and contact not in terms.authorizedContacts:
            terms.authorizedContacts.append(contact)

    # Seed the NDA requirement from the engagement class BEFORE the merge, so an
    # explicit `ndaRequired` in the supplied answers still wins over detection.
    public_signal = _public_program(scope)
    if public_signal:
        terms.ndaRequired = False

    # Merge any supplied answers (from --input engagement-terms.json).
    rejections = _merge(terms, _as_dict(terms_input))

    terms.roeGate, terms.blockingGaps = compute_roe_gate(terms)
    # A malformed RoE input must not greenlight live/privileged testing: fold
    # each rejected leaf into the blocking gaps so the gate fails closed and the
    # auditor sees exactly which answer to re-fill. (#2629, #2635)
    if rejections:
        terms.blockingGaps = terms.blockingGaps + rejections
        terms.roeGate = "fail"

    # Say in the artefact that the NDA blocker was waived and why. A waiver
    # applied invisibly reads, later, as an engagement that had an NDA — the
    # point is that it demonstrably had none. `nda.signed` is left alone. (#3697)
    if not terms.ndaRequired and not terms.nda.signed:
        reason = public_signal or "ndaRequired=false in the supplied terms"
        waiver = (f"no NDA applies to this engagement ({reason}); the NDA "
                  f"blocker is waived and nda.signed stays false")
        terms.notes = f"{terms.notes}; {waiver}" if terms.notes else waiver
        _log(f"NDA blocker waived: {reason}")

    # Schedule note from effort estimate (drives the window clause).
    if effort.get("calendarDaysNeeded"):
        note = (f"effort estimate: ~{effort['calendarDaysNeeded']} calendar-days "
                f"needed (gate {effort.get('coverageGate', 'unknown')})")
        terms.notes = f"{terms.notes}; {note}" if terms.notes else note

    _log(
        f"roeGate={terms.roeGate}, blocking={len(terms.blockingGaps)}, "
        f"signed={terms.signedBeforeTechnicalWork}"
    )
    return terms
