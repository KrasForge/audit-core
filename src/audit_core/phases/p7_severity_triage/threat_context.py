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

# Consequence words in an unenforced assumption's ``breakageConsequence`` (or a
# boundary's crossing data) that mean the finding puts real value at risk — the
# signal that a mechanism-correct-but-PoC-less finding is High impact, not Low.
# Used to derive an IMPACT FLOOR: severity is calibrated up to what the finding
# can cost under the threat model, never down for lack of an authored PoC. (#1964)
_HIGH_CONSEQUENCE = frozenset({
    "drain", "drained", "steal", "stolen", "theft", "seize", "seized",
    "insolvency", "insolvent", "arbitrary", "unauthorized", "unauthorised",
    "brick", "bricked", "freeze", "frozen", "lock", "locked", "loss", "lose",
    "mint", "siphon", "rug",
})

# Canonical severity ranks (lowercase) for the impact floor comparison.
_SEV_RANK: dict[str, int] = {
    "critical": 4, "high": 3, "medium": 2, "low": 1,
    "informational": 0, "info": 0, "": -1,
}


def max_severity(a: str, b: str) -> str:
    """Return the higher-ranked of two severity labels (the impact floor). (#1964)"""
    return a if _SEV_RANK.get((a or "").lower(), -1) >= _SEV_RANK.get((b or "").lower(), -1) else b


def _consequence_floor(*texts: str) -> str:
    """The impact floor a high-consequence description implies ("high" or "")."""
    for text in texts:
        low = (text or "").lower()
        if any(w in low for w in _HIGH_CONSEQUENCE):
            return "high"
    return ""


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

    # Each entry is ``(label, keywords, floor)`` — the reason string, the
    # distinctive tokens to intersect against a finding, and the impact floor the
    # item implies ("high" for a value-at-risk consequence, "" for none). (#1964)
    unenforced_assumptions: list[tuple[str, set[str], str]] = field(default_factory=list)
    risky_boundaries: list[tuple[str, set[str], str]] = field(default_factory=list)
    bug_classes: list[tuple[str, set[str], str]] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not (
            self.unenforced_assumptions or self.risky_boundaries or self.bug_classes
        )

    def items(self) -> list[tuple[str, str, str]]:
        """Every joinable item as ``(key, kind, label)``, in join order.

        ``key`` (``assumption:0``, ``boundary:2``, ``bugClass:1``) is how a
        typed-model judgement names the item it answered about. (#3738)
        """
        out: list[tuple[str, str, str]] = []
        for kind, rows in (("assumption", self.unenforced_assumptions),
                           ("boundary", self.risky_boundaries),
                           ("bugClass", self.bug_classes)):
            out.extend((f"{kind}:{i}", kind, label) for i, (label, _k, _f) in enumerate(rows))
        return out


@dataclass
class ThreatSignals:
    """What a single finding maps to in the threat model."""

    violates_assumption: bool = False
    crosses_boundary: bool = False
    matches_bug_class: bool = False
    reasons: list[str] = field(default_factory=list)
    # The impact floor the matched threat items imply — the severity the finding
    # is worth *at least* under the threat model, regardless of PoC. "" = none.
    # (#1964)
    impact_floor: str = ""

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
        if not isinstance(a, dict) or a.get("enforcedInCode") is True:
            continue
        keywords = _distinctive_tokens(
            a.get("assumption", ""), a.get("breakageConsequence", ""),
        )
        if keywords:
            # An assumption whose breakage drains/steals/freezes value floors the
            # impact of a finding that violates it at High. (#1964)
            floor = _consequence_floor(
                a.get("breakageConsequence", ""), a.get("assumption", ""),
            )
            ctx.unenforced_assumptions.append((a.get("assumption", ""), keywords, floor))

    for b in threat_model.get("trustBoundaries") or []:
        if not isinstance(b, dict):
            continue
        risk = (b.get("riskLevel") or "").lower().strip()
        if risk not in _RISKY_BOUNDARY_LEVELS:
            continue
        texts = [b.get("name", ""), b.get("crossingData", "")]
        assumptions = b.get("assumptions")
        if isinstance(assumptions, list):
            texts.extend(str(x) for x in assumptions)
        keywords = _distinctive_tokens(*texts)
        if keywords:
            # A critical boundary (or a high one whose crossing data describes
            # value at risk) floors impact at High. (#1964)
            floor = "high" if risk == "critical" else _consequence_floor(*texts)
            ctx.risky_boundaries.append((b.get("name", ""), keywords, floor))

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
            # A predicted bug class corroborates *likelihood*, not impact
            # magnitude, so it carries no impact floor.
            ctx.bug_classes.append((label, keywords, ""))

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


#: A typed-model judgement of one (finding, threat item) pair: P(the finding
#: realises the item) and, for a joined value-at-risk item, the impact floor
#: the model graded ("" to keep the item's keyword floor). (#3738)
ItemJudgement = tuple[float, str]


def finding_threat_signals(
    finding: dict,
    ctx: ThreatContext,
    judged: dict[str, ItemJudgement] | None = None,
    *,
    join_threshold: float = 0.7,
) -> ThreatSignals:
    """Join a single *finding* dict to the threat *ctx*.

    A signal fires when the finding shares at least one distinctive token with a
    threat-model item. Returns an all-false :class:`ThreatSignals` for an empty
    context or a tokenless finding, so the caller degrades to its pre-#1273
    behaviour.

    *judged* replaces the token join with the typed model's answer per item
    (keyed as :meth:`ThreatContext.items` names them). One shared token used to
    be enough, so "lock" joined on ``block`` and ``clock``, and every spurious
    join carried an impact floor that raised the grade and suppressed two
    platform caps. With judgements, an item joins only at P >= *join_threshold*
    (the most probable item of each kind), and a finding with no such item gets
    no signal and no floor, exactly as an unmatched finding does. The floor
    math (:func:`max_severity`) is unchanged. (#3738)
    """
    sig = ThreatSignals()
    if ctx.is_empty():
        return sig
    if judged is not None:
        return _judged_signals(ctx, judged, join_threshold)
    tokens = _finding_tokens(finding)
    if not tokens:
        return sig

    for label, keywords, floor in ctx.unenforced_assumptions:
        if tokens & keywords:
            sig.violates_assumption = True
            sig.reasons.append(f"violates unenforced assumption '{label}'")
            sig.impact_floor = max_severity(sig.impact_floor, floor)
            break
    for label, keywords, floor in ctx.risky_boundaries:
        if tokens & keywords:
            sig.crosses_boundary = True
            sig.reasons.append(f"crosses high-risk trust boundary '{label}'")
            sig.impact_floor = max_severity(sig.impact_floor, floor)
            break
    for label, keywords, _floor in ctx.bug_classes:
        if tokens & keywords:
            sig.matches_bug_class = True
            sig.reasons.append(f"matches predicted bug class '{label}'")
            break
    return sig


def _judged_signals(ctx: ThreatContext, judged: dict[str, ItemJudgement],
                    threshold: float) -> ThreatSignals:
    """:func:`finding_threat_signals` from typed-model judgements. Pure. (#3738)"""
    sig = ThreatSignals()
    kinds = (
        ("assumption", ctx.unenforced_assumptions, "violates unenforced assumption"),
        ("boundary", ctx.risky_boundaries, "crosses high-risk trust boundary"),
        ("bugClass", ctx.bug_classes, "matches predicted bug class"),
    )
    for kind, rows, phrase in kinds:
        best: tuple[float, int] | None = None
        for i in range(len(rows)):
            p = judged.get(f"{kind}:{i}", (0.0, ""))[0]
            if p >= threshold and (best is None or p > best[0]):
                best = (p, i)
        if best is None:
            continue
        label, _keywords, keyword_floor = rows[best[1]]
        sig.reasons.append(f"{phrase} '{label}'")
        if kind == "assumption":
            sig.violates_assumption = True
        elif kind == "boundary":
            sig.crosses_boundary = True
        else:
            sig.matches_bug_class = True
            continue  # a bug class corroborates likelihood, never an impact floor
        floor = judged.get(f"{kind}:{best[1]}", (0.0, ""))[1] or keyword_floor
        sig.impact_floor = max_severity(sig.impact_floor, floor)
    return sig
