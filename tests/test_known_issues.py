"""Lock-in tests for the cross-engagement known-issue store (#1295).

A new finding must be recognised as (a) a shipped corpus *pattern* — annotated
with ``knownPattern`` + a remediation reference — and (b) a *prior-engagement*
recurrence — matched by code-locus even when reworded and annotated with a
``priorEngagementRef``. The store must degrade cleanly (empty store → no match).
"""

from __future__ import annotations

from audit_core.known_issues import (
    SOURCE_CORPUS,
    SOURCE_PRIOR,
    KnownIssueStore,
    build_known_issue_store,
    known_issue_from_corpus,
    known_issue_from_prior_finding,
)

# ── corpus entries ─────────────────────────────────────────────────────────


def test_corpus_dict_lifts_into_known_issue():
    ki = known_issue_from_corpus({
        "id": "ac-tx-origin-auth",
        "title": "tx.origin used for authorization (phishable)",
        "classification": "access-control",
        "pattern": "tx-origin",
        "severityPrior": "medium",
        "example": "https://swcregistry.io/docs/SWC-115",
        "preconditions": ["authorization compares tx.origin"],
    })
    assert ki.source == SOURCE_CORPUS
    assert ki.classification == "access-control"
    assert ki.fingerprint == ""  # corpus patterns are not localised
    assert ki.severityPrior == "medium"
    assert ki.remediation == "https://swcregistry.io/docs/SWC-115"


def test_corpus_match_annotates_known_pattern_and_remediation():
    store = build_known_issue_store(corpus=[{
        "id": "vault-inflation",
        "title": "Vault share inflation lets attacker drain deposits",
        "classification": "theft",
        "pattern": "share inflation deposit vault drain",
        "severityPrior": "high",
        "example": "https://docs.example/first-deposit-inflation",
    }])
    match = store.match({
        "title": "Attacker can drain vault via share inflation",
        "classification": "theft",
        "affectedCode": "src/Vault.sol:deposit()",
    })
    assert match is not None
    assert match.band == "high"
    assert match.matchSource == SOURCE_CORPUS
    assert match.knownPattern  # names the corpus pattern
    assert match.priorEngagementRef == ""
    assert match.suggestedRemediation == "https://docs.example/first-deposit-inflation"


# ── prior-engagement recurrence ────────────────────────────────────────────


def test_prior_finding_lifts_with_locus_fingerprint():
    ki = known_issue_from_prior_finding(
        {
            "id": "ACME-01",
            "title": "Reentrancy in withdraw drains the vault",
            "classification": "reentrancy",
            "affectedCode": "src/Vault.sol:withdraw()",
            "recommendation": "Add a nonReentrant guard on withdraw().",
        },
        engagement="acme-2025",
    )
    assert ki is not None
    assert ki.source == SOURCE_PRIOR
    assert ki.fingerprint  # localised by file::function::classification
    assert ki.engagementRef == "acme-2025"
    assert ki.remediation == "Add a nonReentrant guard on withdraw()."


def test_prior_finding_without_title_or_locus_is_dropped():
    assert known_issue_from_prior_finding({"classification": "dos"}) is None


def test_exact_locus_recurrence_scores_high_even_when_reworded():
    store = build_known_issue_store(
        corpus=[],
        prior_findings=[{
            "id": "ACME-01",
            "title": "Reentrancy in withdraw drains the vault",
            "classification": "reentrancy",
            "affectedCode": "src/Vault.sol:withdraw()",
            "recommendation": "Add a nonReentrant guard.",
        }],
        engagement="acme-2025",
    )
    # Same file/function/classification, completely different wording.
    match = store.match({
        "title": "Cross-function reentry lets a caller re-enter the pool",
        "classification": "reentrancy",
        "affectedCode": "contracts/src/Vault.sol:withdraw()",
    })
    assert match is not None
    assert match.matchSource == SOURCE_PRIOR
    assert match.band == "high"
    assert match.priorEngagementRef == "acme-2025:ACME-01"
    assert match.suggestedRemediation == "Add a nonReentrant guard."


def test_different_locus_does_not_get_exact_boost():
    store = build_known_issue_store(
        corpus=[],
        prior_findings=[{
            "id": "ACME-01",
            "title": "Reentrancy in withdraw drains the vault",
            "classification": "reentrancy",
            "affectedCode": "src/Vault.sol:withdraw()",
        }],
    )
    # Different function → no exact-locus floor; unrelated wording → low/none.
    match = store.match({
        "title": "Gas optimization in a loop counter",
        "classification": "gas",
        "affectedCode": "src/Math.sol:sum()",
    })
    assert match is not None
    assert match.band in ("none", "low")


# ── degradation ────────────────────────────────────────────────────────────


def test_empty_store_returns_no_match():
    store = KnownIssueStore()
    assert store.match({"title": "anything", "classification": "theft"}) is None
    assert len(store) == 0


def test_score_duplicate_likelihood_annotates_prior_engagement():
    """7A.5 promotes a prior-engagement recurrence and seeds remediation."""
    from audit_core.models import SeverityPrepFinding
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        score_duplicate_likelihood,
    )

    spf = SeverityPrepFinding(
        findingId="F-1",
        title="Reentrancy lets a caller re-enter withdraw",
    )
    findings = [{
        "id": "F-1",
        "title": "Reentrancy lets a caller re-enter withdraw",
        "classification": "reentrancy",
        "affectedCode": "src/Vault.sol:withdraw()",
    }]
    prior = [{
        "id": "ACME-01",
        "title": "Reentrancy in withdraw drains the vault",
        "classification": "reentrancy",
        "affectedCode": "contracts/src/Vault.sol:withdraw()",
        "recommendation": "Add a nonReentrant guard.",
    }]
    score_duplicate_likelihood([spf], findings, [], prior, engagement="acme-2025")
    dl = spf.duplicateLikelihood
    assert dl.matchSource == "prior-engagement"
    assert dl.band == "high"
    assert dl.priorEngagementRef == "acme-2025:ACME-01"
    assert dl.suggestedRemediation == "Add a nonReentrant guard."


def test_build_store_combines_corpus_and_prior():
    store = build_known_issue_store(
        corpus=[{"id": "c1", "title": "t", "classification": "theft",
                 "pattern": "p", "severityPrior": "high", "example": "e"}],
        prior_findings=[{
            "id": "P-1", "title": "prior", "classification": "dos",
            "affectedCode": "A.sol:f()",
        }],
    )
    assert len(store) == 2
    sources = {ki.source for ki in store.issues}
    assert sources == {SOURCE_CORPUS, SOURCE_PRIOR}
