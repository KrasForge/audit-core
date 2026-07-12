"""Historical-corpus dedup — "have we seen this before?" scoring (#1295).

The framework ships a distilled findings-corpus (:mod:`audit_core.phases.
p2_threat_modeling.findings_corpus`) and 7A scores each finding's
duplicate-likelihood *within a run* against it. That corpus is only ever
compared title-to-title and it never learns from what prior engagements actually
reported — so auditors keep re-discovering the same class of bug and the "is
this a known pattern / did we already report this on a past engagement?" signal
is missing.

This module turns the corpus (and any prior engagements' findings) into a real
**known-issue store**: every known issue is keyed by its *classification* and a
*code-locus fingerprint* (file :: function :: classification, from
:mod:`audit_core.dedup`). A new finding is scored against the store, and the
best match is returned as an annotation carrying:

* ``knownPattern`` — the corpus pattern this finding resembles,
* ``priorEngagementRef`` — the prior engagement + finding id it recurs from,
* ``suggestedRemediation`` — the fix reference the match already carries.

An *exact* code-locus recurrence (same file/function/classification seen on a
prior engagement) is the strongest signal and is banded ``high`` regardless of
wording; otherwise the score blends classification equality with token overlap,
so a reworded write-up of a known pattern still scores. The result feeds 7A's
:class:`~audit_core.models.DuplicateLikelihood` (and, through it, severity and
the report's "previously seen in X" note).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from audit_core.dedup import locus_fingerprint

if TYPE_CHECKING:
    from audit_core.phases.p2_threat_modeling.findings_corpus import CorpusPattern

# Match sources, mirroring the vocabulary already used by 7A's scorer.
SOURCE_CORPUS = "findings-corpus"
SOURCE_PRIOR = "prior-engagement"

# Band thresholds, kept in lock-step with 7A's duplicate-likelihood bands so a
# store match and the legacy scorer agree on what "high"/"medium" means.
_BAND_HIGH = 0.6
_BAND_MEDIUM = 0.35
_BAND_LOW = 0.15

# An exact code-locus recurrence (same file/function/classification on a prior
# engagement) is a near-certain duplicate: floor its score into the high band
# even when the write-up was reworded.
_EXACT_LOCUS_SCORE = 0.9


def _tokens(text: str) -> set[str]:
    """Split text into meaningful (len > 3) lowercase tokens."""
    out: set[str] = set()
    for tok in re.split(r"[^a-zA-Z0-9_]+", (text or "").lower()):
        if len(tok) > 3:
            out.add(tok)
    return out


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def _norm_classification(value: object) -> str:
    """Normalise a bug-class token: lowercase, spaces/underscores → hyphen."""
    token = str(value or "").lower().strip()
    return re.sub(r"[\s_]+", "-", token)


def _band(score: float) -> str:
    if score >= _BAND_HIGH:
        return "high"
    if score >= _BAND_MEDIUM:
        return "medium"
    if score >= _BAND_LOW:
        return "low"
    return "none"


@dataclass(frozen=True)
class KnownIssue:
    """One entry in the known-issue store.

    ``fingerprint`` is the code-locus key (empty for corpus patterns, which are
    not tied to a concrete site); ``tokens`` are the pre-computed matching
    tokens; ``remediation`` is the fix reference the match will suggest.
    """

    ref: str
    source: str          # SOURCE_CORPUS | SOURCE_PRIOR
    classification: str
    fingerprint: str
    title: str
    tokens: frozenset[str]
    severityPrior: str = ""
    remediation: str = ""
    engagementRef: str = ""


@dataclass(frozen=True)
class KnownIssueMatch:
    """The best known-issue match for a finding, ready to annotate 7A."""

    score: float
    band: str
    matchSource: str
    closestMatch: str
    knownPattern: str = ""
    priorEngagementRef: str = ""
    suggestedRemediation: str = ""
    severityPrior: str = ""


def known_issue_from_corpus(pattern: CorpusPattern | dict) -> KnownIssue:
    """Lift a distilled corpus pattern into a known-issue entry.

    Accepts either a :class:`CorpusPattern` object or the trimmed corpus dict
    that 7A already threads through (``{id, title, classification, ...}``), so
    the store stays consistent with whatever the caller passes to the scorer.
    """
    if isinstance(pattern, dict):
        ref = str(pattern.get("id") or "")
        title = str(pattern.get("title") or "")
        category = pattern.get("category") or pattern.get("classification") or ""
        pattern_name = str(pattern.get("pattern") or pattern.get("affectedCode") or "")
        preconditions = pattern.get("preconditions") or []
        severity_prior = str(pattern.get("severityPrior") or "")
        example = str(pattern.get("example") or "")
    else:
        ref = pattern.id
        title = pattern.title
        category = pattern.category
        pattern_name = pattern.pattern
        preconditions = list(pattern.preconditions)
        severity_prior = pattern.severity_prior
        example = pattern.example
    tokens = _tokens(" ".join([
        title,
        pattern_name,
        " ".join(str(p) for p in preconditions),
    ]))
    return KnownIssue(
        ref=ref,
        source=SOURCE_CORPUS,
        classification=_norm_classification(category),
        fingerprint="",  # corpus patterns are not localised to one site
        title=title,
        tokens=frozenset(tokens),
        severityPrior=severity_prior,
        # The canonical example is the fix reference we surface as remediation.
        remediation=example,
    )


def known_issue_from_prior_finding(
    finding: dict, engagement: str = "",
) -> KnownIssue | None:
    """Lift a prior engagement's finding into a known-issue entry.

    Returns ``None`` for a finding with neither a title nor a code locus — such
    a record carries no reusable signal.
    """
    ref = str(
        finding.get("id") or finding.get("candidateId")
        or finding.get("findingId") or "",
    ).strip()
    title = str(finding.get("title") or "").strip()
    fingerprint = locus_fingerprint(finding)
    if not title and not fingerprint:
        return None
    classification = _norm_classification(
        finding.get("classification")
        or finding.get("suggestedClassification")
        or finding.get("impactCategory"),
    )
    tokens = _tokens(" ".join([
        title,
        str(finding.get("affectedCode") or finding.get("affectedFunction") or ""),
        str(finding.get("rootCause") or ""),
        " ".join(finding.get("tags") or []),
    ]))
    remediation = str(
        finding.get("recommendation") or finding.get("remediation") or "",
    ).strip()
    return KnownIssue(
        ref=ref or title,
        source=SOURCE_PRIOR,
        classification=classification,
        fingerprint=fingerprint,
        title=title or ref,
        tokens=frozenset(tokens),
        severityPrior=str(finding.get("severity") or "").strip().lower(),
        remediation=remediation,
        engagementRef=engagement.strip(),
    )


@dataclass
class KnownIssueStore:
    """A queryable store of known issues (corpus + prior engagements)."""

    issues: list[KnownIssue] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.issues)

    def _similarity(
        self, cls: str, tokens: set[str], fingerprint: str, known: KnownIssue,
    ) -> float:
        """Blend classification equality, token overlap and locus recurrence."""
        cls_match = 1.0 if cls and known.classification == cls else 0.0
        base = 0.5 * cls_match + 0.5 * _jaccard(tokens, set(known.tokens))
        # An exact code-locus recurrence on a prior engagement is a near-certain
        # duplicate — floor it into the high band regardless of wording.
        if fingerprint and known.fingerprint and known.fingerprint == fingerprint:
            return max(base, _EXACT_LOCUS_SCORE)
        return base

    def match(self, finding: dict) -> KnownIssueMatch | None:
        """Score ``finding`` against the store; return the best match or ``None``.

        ``None`` is returned only for an empty store; otherwise the strongest
        entry is always returned (its band may be ``"none"`` when nothing is
        close), so callers get a consistent annotation shape.
        """
        if not self.issues:
            return None
        cls = _norm_classification(
            finding.get("classification")
            or finding.get("suggestedClassification")
            or finding.get("impactCategory"),
        )
        tokens = _tokens(" ".join([
            str(finding.get("title") or ""),
            str(finding.get("rootCause") or ""),
            str(finding.get("invariantViolated") or ""),
            " ".join(finding.get("callSequence") or []),
            str(finding.get("affectedCode") or finding.get("affectedFunction") or ""),
            " ".join(finding.get("tags") or []),
        ]))
        fingerprint = locus_fingerprint(finding)

        best: KnownIssue | None = None
        best_score = -1.0
        for known in self.issues:
            score = self._similarity(cls, tokens, fingerprint, known)
            if score > best_score:
                best_score = score
                best = known
        assert best is not None  # store is non-empty
        score = round(max(best_score, 0.0), 3)
        return KnownIssueMatch(
            score=score,
            band=_band(score),
            matchSource=best.source,
            closestMatch=best.title or best.ref,
            knownPattern=best.title if best.source == SOURCE_CORPUS else "",
            priorEngagementRef=(
                f"{best.engagementRef}:{best.ref}".strip(":")
                if best.source == SOURCE_PRIOR else ""
            ),
            suggestedRemediation=best.remediation,
            severityPrior=best.severityPrior,
        )


def build_known_issue_store(
    corpus: Iterable[CorpusPattern | dict] | None = None,
    prior_findings: list[dict] | None = None,
    *,
    engagement: str = "",
) -> KnownIssueStore:
    """Assemble a known-issue store from the corpus and prior engagements.

    ``corpus`` may be an iterable of :class:`CorpusPattern` objects; pass
    ``None`` to load the shipped corpus. ``prior_findings`` is any list of
    prior-engagement finding dicts (keyed into the store by code-locus).
    """
    issues: list[KnownIssue] = []

    patterns = corpus
    if patterns is None:
        try:
            from audit_core.phases.p2_threat_modeling.findings_corpus import (
                load_corpus,
            )

            patterns = load_corpus()
        except Exception:  # corpus is optional — degrade gracefully
            patterns = ()
    for pattern in patterns or ():
        issues.append(known_issue_from_corpus(pattern))

    for finding in prior_findings or []:
        if not isinstance(finding, dict):
            continue
        entry = known_issue_from_prior_finding(finding, engagement)
        if entry is not None:
            issues.append(entry)

    return KnownIssueStore(issues=issues)


__all__ = [
    "SOURCE_CORPUS",
    "SOURCE_PRIOR",
    "KnownIssue",
    "KnownIssueMatch",
    "KnownIssueStore",
    "build_known_issue_store",
    "known_issue_from_corpus",
    "known_issue_from_prior_finding",
]
