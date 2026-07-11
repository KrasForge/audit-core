"""
Phase 7 — Threat-model join for severity (shared by 7A prep and 7B calibration).

The p2 ``threat-model.json`` records the trust boundaries and environment
assumptions the protocol *relies on but does not enforce in code*, plus the bug
classes the threat model predicted. 7A/7B load it and thread ``threat_model``
into their orchestrators but historically read it in *neither* (#1273), so a
finding that crosses an unenforced trust boundary or violates an unenforced
environment assumption never had that context reflected in its severity or
confidence — severity was computed without the threat context sitting right
there.

This module parses the threat model once (:func:`build_threat_context`) and joins
each finding to it by shared *distinctive* vocabulary (:func:`finding_threat_signals`),
reusing the very ``rich_tokens`` / ``STOPWORDS`` substrate 7A/7B already chain on
so the join agrees with chain detection instead of matching on filler words like
``token``/``transfer``.

Degrades cleanly: an empty, absent, or simplified threat model yields an empty
context, and every finding then reports no threat signals, so callers leave
severity/confidence untouched.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from audit_core.exploit_chaining import STOPWORDS, rich_tokens

# riskLevels that mark a trust boundary as weakly guarded / dangerous — the p2
# emitters write these lowercase (``trust_boundaries.py``). Only such boundaries
# are treated as "unenforced" enough to inform severity; a low/medium boundary
# does not, on its own, move a finding.
_RISKY_BOUNDARY_LEVELS = frozenset({"high", "critical"})


def _distinctive_tokens(*texts: str) -> set[str]:
    """Identifier-like tokens (len>3, non-stopword, non-numeric) from free text.

    This is the same filter :func:`audit_core.exploit_chaining.rich_tokens`
    applies to a finding's code-reference fields, so both sides of the join share
    one vocabulary and a match means a genuinely distinctive term is common to the
    finding and the threat-model item — not a ubiquitous word like ``token``.
    """
    tokens: set[str] = set()
    for text in texts:
        for tok in re.split(r"[^a-zA-Z0-9_]+", (text or "").lower()):
            if len(tok) > 3 and tok not in STOPWORDS and not tok.isdigit():
                tokens.add(tok)
    return tokens


@dataclass
class ThreatContext:
    """Parsed, join-ready view of a threat model.

    Each entry is ``(label, keywords)`` — a human-readable name for the reason
    string plus the distinctive tokens to intersect against a finding.
    """

    unenforced_assumptions: list[tuple[str, set[str]]] = field(default_factory=list)
    risky_boundaries: list[tuple[str, set[str]]] = field(default_factory=list)
    bug_classes: list[tuple[str, set[str]]] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not (
            self.unenforced_assumptions or self.risky_boundaries or self.bug_classes
        )


@dataclass
class ThreatSignals:
    """What a single finding maps to in the threat model."""

    violates_assumption: bool = False
    crosses_boundary: bool = False
    matches_bug_class: bool = False
    reasons: list[str] = field(default_factory=list)

    @property
    def informed(self) -> bool:
        """True when the threat model has anything to say about this finding."""
        return (
            self.violates_assumption
            or self.crosses_boundary
            or self.matches_bug_class
        )


def build_threat_context(threat_model: dict | None) -> ThreatContext:
    """Parse ``threat-model.json`` into a join-ready :class:`ThreatContext`.

    Only *unenforced* environment assumptions (``enforcedInCode`` falsey) and
    *high-risk* trust boundaries are kept: an assumption the code already enforces
    cannot be silently violated, and a low/medium boundary is not a severity
    signal on its own. Returns an empty context for anything that is not a dict or
    that carries none of these fields (e.g. the simplified fixtures older callers
    pass), which callers treat as "no threat context — leave severity alone".
    """
    ctx = ThreatContext()
    if not isinstance(threat_model, dict):
        return ctx

    for a in threat_model.get("environmentAssumptions") or []:
        if not isinstance(a, dict) or a.get("enforcedInCode"):
            continue
        keywords = _distinctive_tokens(
            a.get("assumption", ""), a.get("breakageConsequence", ""),
        )
        if keywords:
            ctx.unenforced_assumptions.append((a.get("assumption", ""), keywords))

    for b in threat_model.get("trustBoundaries") or []:
        if not isinstance(b, dict):
            continue
        if (b.get("riskLevel") or "").lower().strip() not in _RISKY_BOUNDARY_LEVELS:
            continue
        texts = [b.get("name", ""), b.get("crossingData", "")]
        assumptions = b.get("assumptions")
        if isinstance(assumptions, list):
            texts.extend(str(x) for x in assumptions)
        keywords = _distinctive_tokens(*texts)
        if keywords:
            ctx.risky_boundaries.append((b.get("name", ""), keywords))

    for c in threat_model.get("topBugClasses") or []:
        if isinstance(c, dict):
            label = c.get("bugClass", "")
            keywords = _distinctive_tokens(label, c.get("rationale", ""))
        elif isinstance(c, str):
            label = c
            keywords = _distinctive_tokens(c)
        else:
            continue
        if keywords:
            ctx.bug_classes.append((label, keywords))

    return ctx


def _finding_tokens(finding: dict) -> set[str]:
    """Distinctive tokens for a finding: its code-reference substrate plus the
    category signals (classification / impact) that carry the boundary/assumption
    vocabulary but are not in ``rich_tokens``' field set."""
    tokens = rich_tokens(finding)
    tokens |= _distinctive_tokens(
        finding.get("classification", "") or finding.get("suggestedClassification", ""),
        finding.get("impact", ""),
    )
    return tokens


def finding_threat_signals(finding: dict, ctx: ThreatContext) -> ThreatSignals:
    """Join a single *finding* dict to the threat *ctx*.

    A signal fires when the finding shares at least one distinctive token with a
    threat-model item. Returns an all-false :class:`ThreatSignals` for an empty
    context or a tokenless finding, so the caller degrades to its pre-#1273
    behaviour.
    """
    sig = ThreatSignals()
    if ctx.is_empty():
        return sig
    tokens = _finding_tokens(finding)
    if not tokens:
        return sig

    for label, keywords in ctx.unenforced_assumptions:
        if tokens & keywords:
            sig.violates_assumption = True
            sig.reasons.append(f"violates unenforced assumption '{label}'")
            break
    for label, keywords in ctx.risky_boundaries:
        if tokens & keywords:
            sig.crosses_boundary = True
            sig.reasons.append(f"crosses high-risk trust boundary '{label}'")
            break
    for label, keywords in ctx.bug_classes:
        if tokens & keywords:
            sig.matches_bug_class = True
            sig.reasons.append(f"matches predicted bug class '{label}'")
            break
    return sig
