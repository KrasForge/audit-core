"""Tests for Phase 9C — Manual Remediation Finalisation (#539)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import Remediation, RemediationSignoff
from audit_core.phases.p9_remediation.manual_remediation import (
    build_fix_review_letter,
    derive_residual_risks,
    derive_statuses,
    run_manual_remediation,
)
from audit_core.phases.p9_remediation.semi_automated_remediation import (
    run_semi_automated_remediation,
)


def test_derive_statuses_fixed() -> None:
    remediation = {"fixes": [
        {"findingId": "H-01", "status": "fix-identified", "rootCauseAddressed": True},
    ]}
    from audit_core.models import RemediationReview
    statuses = derive_statuses(remediation, RemediationReview(), {})
    assert statuses[0].status == "fixed"
    assert statuses[0].verdict == "accept"


def test_derive_statuses_acknowledged() -> None:
    remediation = {"fixes": [{"findingId": "H-01", "status": "no-fix-found"}]}
    from audit_core.models import RemediationReview
    statuses = derive_statuses(remediation, RemediationReview(), {})
    assert statuses[0].status == "acknowledged"
    # #1220: an unreviewed / no-fix finding must NOT auto-accept.
    assert statuses[0].verdict == ""


def test_derive_statuses_poc_still_works_not_fixed() -> None:
    # #1220: rootCauseAddressed but the re-run PoC still lands → not fixed.
    remediation = {"fixes": [{
        "findingId": "H-01", "status": "fix-identified",
        "rootCauseAddressed": True, "pocResult": "exploit-still-works",
    }]}
    from audit_core.models import RemediationReview
    statuses = derive_statuses(remediation, RemediationReview(), {})
    assert statuses[0].status == "partial"
    assert statuses[0].verdict == "reject"
    assert "exploit-still-works" in statuses[0].note


def test_derive_statuses_regression_fail_not_fixed() -> None:
    # #1220: PoC neutralised but the regression suite fails → not fixed.
    remediation = {"fixes": [{
        "findingId": "H-01", "status": "fix-identified",
        "rootCauseAddressed": True, "pocResult": "exploit-neutralised",
        "regressionResult": "fail",
    }]}
    from audit_core.models import RemediationReview
    statuses = derive_statuses(remediation, RemediationReview(), {})
    assert statuses[0].status == "partial"
    assert statuses[0].verdict == "reject"


def test_derive_statuses_poc_neutralised_is_fixed() -> None:
    remediation = {"fixes": [{
        "findingId": "H-01", "status": "fix-identified",
        "rootCauseAddressed": True, "pocResult": "exploit-neutralised",
        "regressionResult": "pass",
    }]}
    from audit_core.models import RemediationReview
    statuses = derive_statuses(remediation, RemediationReview(), {})
    assert statuses[0].status == "fixed"
    assert statuses[0].verdict == "accept"


def test_derive_residual_risks_skips_fixed() -> None:
    from audit_core.models import RemediationStatus
    statuses = [
        RemediationStatus(findingId="H-01", status="fixed", verdict="accept"),
        RemediationStatus(findingId="M-01", status="mitigated", verdict="accept"),
    ]
    findings = {"findings": [
        {"id": "M-01", "title": "issue", "severity": "Medium"},
    ]}
    residual = derive_residual_risks(statuses, findings)
    assert len(residual) == 1
    assert residual[0].findingId == "M-01"


def test_residual_risk_owner_from_scope_engagement() -> None:
    # #1234: residual-risk owner comes from the engagement client, not a
    # (nonexistent) finding.owner field.
    remediation = {"fixes": [{"findingId": "H-01", "status": "no-fix-found"}]}
    result = run_manual_remediation(
        Path("/tmp/repo"), remediation, {},
        findings={"findings": [{"id": "H-01", "title": "bug", "severity": "High",
                                "owner": "ignored-finding-owner"}]},
        scope={"engagement": {"client": "AcmeProtocol"}},
    )
    assert result.residualRisks[0].owner == "AcmeProtocol"


def test_fix_review_letter() -> None:
    from audit_core.models import RemediationStatus
    statuses = [RemediationStatus(findingId="H-01", status="fixed", verdict="accept")]
    letter = build_fix_review_letter(statuses, [])
    assert "1 finding" in letter


def test_run_finalise_signed(tmp_path: Path) -> None:
    remediation = {"fixes": [
        {"findingId": "H-01", "status": "fix-identified", "rootCauseAddressed": True},
    ]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    result = run_manual_remediation(
        tmp_path, remediation, rv.to_dict(),
        findings={"findings": [{"id": "H-01", "title": "bug", "severity": "High"}]},
        auditor="alice", date="2026-07-08", verified_commit_range="a..b",
    )
    assert isinstance(result, Remediation)
    assert isinstance(result.signoff, RemediationSignoff)
    assert result.signoff.signed is True
    assert result.signoff.verifiedCommitRange == "a..b"
    assert result.statuses[0].status == "fixed"
    # base 9A data preserved through reconstruction
    assert result.fixes[0].findingId == "H-01"


def test_run_finalise_preserves_review(tmp_path: Path) -> None:
    remediation = {"fixes": [{"findingId": "H-01", "commitHash": ""}]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    result = run_manual_remediation(tmp_path, remediation, rv.to_dict())
    assert len(result.review.reviews) == 1


def test_run_finalise_serialisable(tmp_path: Path) -> None:
    result = run_manual_remediation(tmp_path, {}, {})
    text = json.dumps(result.to_dict(), indent=2)
    parsed = json.loads(text)
    assert "statuses" in parsed
    assert "residualRisks" in parsed
    assert "signoff" in parsed
    assert "review" in parsed


def test_override_only_id_is_emitted() -> None:
    # #1228: an override for a finding not in fixes/review is still emitted.
    from audit_core.models import RemediationReview
    statuses = derive_statuses(
        {}, RemediationReview(), {},
        overrides={"X-99": {"status": "disputed", "verdict": "reject", "note": "n"}},
    )
    by_id = {s.findingId: s for s in statuses}
    assert "X-99" in by_id
    assert by_id["X-99"].status == "disputed"
    assert by_id["X-99"].verdict == "reject"


def test_signoff_blocked_by_reject(tmp_path: Path) -> None:
    # #1229: a rejected fix blocks sign-off even with an auditor name supplied.
    remediation = {"fixes": [{"findingId": "H-01", "status": "fix-identified"}]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    result = run_manual_remediation(
        tmp_path, remediation, rv.to_dict(),
        findings={"findings": [{"id": "H-01", "title": "bug", "severity": "High"}]},
        auditor="alice",
        status_overrides={"H-01": {"status": "disputed", "verdict": "reject"}},
    )
    assert result.signoff.signed is False
