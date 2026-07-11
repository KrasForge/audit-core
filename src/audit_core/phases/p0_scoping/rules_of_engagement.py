"""
Phase 0.8 — Rules of Engagement & Legal Logistics

Captures the legal/access framework for a *private* engagement (NDA, disclosure
policy, safe harbor, testnet-vs-mainnet permission, RPC/infra access) and gates
technical work on it. Emits ``engagement-terms.json``.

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


def _merge(obj: object, data: dict) -> None:
    """Shallow-merge a plain dict into a (possibly nested) dataclass in place."""
    if not is_dataclass(obj) or not isinstance(data, dict):
        return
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
                _merge(current, value)
            else:
                _log(f"ignoring scalar override for nested field '{key}'")
        else:
            setattr(obj, key, value)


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
    if not terms.nda.signed:
        gaps.append("NDA not signed")
    if not terms.disclosure.policy:
        gaps.append("disclosure policy not captured "
                    "(coordinated/immediate/embargoed)")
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

    # Seed from scope: client + authorized contacts hint.
    eng = scope.get("engagement", {})
    if eng.get("client"):
        terms.notes = f"client: {eng['client']}"
    if intake:
        for contact in (intake.get("questionnaire", {}) or {}).get(
                "authorizedContacts", []) or []:
            if contact and contact not in terms.authorizedContacts:
                terms.authorizedContacts.append(contact)

    # Merge any supplied answers (from --input engagement-terms.json).
    if terms_input:
        _merge(terms, terms_input)

    terms.roeGate, terms.blockingGaps = compute_roe_gate(terms)

    # Schedule note from effort estimate (drives the window clause).
    if effort and effort.get("calendarDaysNeeded"):
        note = (f"effort estimate: ~{effort['calendarDaysNeeded']} calendar-days "
                f"needed (gate {effort.get('coverageGate', 'unknown')})")
        terms.notes = f"{terms.notes}; {note}" if terms.notes else note

    _log(
        f"roeGate={terms.roeGate}, blocking={len(terms.blockingGaps)}, "
        f"signed={terms.signedBeforeTechnicalWork}"
    )
    return terms
