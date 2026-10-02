"""Tests for Phase 9C — Manual Remediation Finalisation (#539)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    Remediation,
    RemediationSignoff,
    RemediationStatus,
)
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
    statuses = derive_statuses(remediation, RemediationReview())
    assert statuses[0].status == "fixed"
    assert statuses[0].verdict == "accept"


def test_rootcause_verdict_hint_appends_note_without_changing_status() -> None:
    # A "symptom-only" agent verdict surfaces as a note hint but must NOT change
    # the derived status/verdict — the accountable decision stays with the auditor.
    remediation = {"fixes": [
        {"findingId": "H-01", "status": "fix-identified", "rootCauseAddressed": True},
    ]}
    from audit_core.models import RemediationReview
    overlay = {"verdicts": [{"findingId": "H-01", "rootCauseVerdict": "symptom-only",
                             "rootCauseRationale": "guards entry, not invariant"}]}
    statuses = derive_statuses(remediation, RemediationReview(),
                               rootcause_verdicts=overlay)
    assert statuses[0].status == "fixed"       # unchanged
    assert statuses[0].verdict == "accept"     # unchanged
    assert "root-cause review: symptom-only" in statuses[0].note
    assert "guards entry" in statuses[0].note


def test_rootcause_verdict_fixed_adds_no_note() -> None:
    remediation = {"fixes": [
        {"findingId": "H-01", "status": "fix-identified", "rootCauseAddressed": True},
    ]}
    from audit_core.models import RemediationReview
    overlay = {"verdicts": [{"findingId": "H-01", "rootCauseVerdict": "fixed-root-cause"}]}
    statuses = derive_statuses(remediation, RemediationReview(),
                               rootcause_verdicts=overlay)
    assert statuses[0].note == ""  # a clean verdict adds no hint


def test_derive_statuses_acknowledged() -> None:
    remediation = {"fixes": [{"findingId": "H-01", "status": "no-fix-found"}]}
    from audit_core.models import RemediationReview
    statuses = derive_statuses(remediation, RemediationReview())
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
    statuses = derive_statuses(remediation, RemediationReview())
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
    statuses = derive_statuses(remediation, RemediationReview())
    assert statuses[0].status == "partial"
    assert statuses[0].verdict == "reject"


def test_derive_statuses_poc_neutralised_is_fixed() -> None:
    remediation = {"fixes": [{
        "findingId": "H-01", "status": "fix-identified",
        "rootCauseAddressed": True, "pocResult": "exploit-neutralised",
        "regressionResult": "pass",
    }]}
    from audit_core.models import RemediationReview
    statuses = derive_statuses(remediation, RemediationReview())
    assert statuses[0].status == "fixed"
    assert statuses[0].verdict == "accept"


def test_derive_statuses_honours_documented_verified_status() -> None:
    # #1230: an auditor hand-editing remediation.json per doc 9.5's *documented*
    # schema writes status="verified" (the historical doc vocabulary). Before the
    # reconciliation this hit the else branch and was silently demoted to
    # "acknowledged" — a verified fix downgraded. It must now be honoured and map
    # to "fixed", even without the separate rootCauseAddressed flag, since
    # "verified" already asserts a complete, root-caused fix.
    from audit_core.models import RemediationReview
    remediation = {"fixes": [{"findingId": "H-01", "status": "verified"}]}
    statuses = derive_statuses(remediation, RemediationReview())
    assert statuses[0].status == "fixed"
    assert statuses[0].verdict == "accept"


def test_derive_statuses_documented_vocabulary_mapped_not_demoted() -> None:
    # #1230: the full documented fixes[].status vocabulary maps to the final
    # enum instead of falling through to "acknowledged".
    from audit_core.models import RemediationReview
    cases = {
        "verified": "fixed",
        "incomplete": "partial",
        "new-issue-introduced": "partial",
        "not-fixed": "acknowledged",
    }
    for doc_status, expected in cases.items():
        remediation = {"fixes": [{
            "findingId": "H-01", "status": doc_status,
            "rootCauseAddressed": True,
        }]}
        statuses = derive_statuses(remediation, RemediationReview())
        assert statuses[0].status == expected, (doc_status, statuses[0].status)


def test_derive_statuses_documented_poc_still_passes_refutes() -> None:
    # #1230: the documented pocResult spelling "still-passes" (== the code's
    # "exploit-still-works") is recognised as a refutation, so a fix an auditor
    # marked "verified" but whose re-run PoC still lands is caught, not accepted.
    from audit_core.models import RemediationReview
    remediation = {"fixes": [{
        "findingId": "H-01", "status": "verified", "rootCauseAddressed": True,
        "pocResult": "still-passes",
    }]}
    statuses = derive_statuses(remediation, RemediationReview())
    assert statuses[0].status == "partial"
    assert statuses[0].verdict == "reject"


def test_derive_statuses_fix_referenced_still_acknowledged() -> None:
    # #1230 compat guard: the #1221 code vocabulary is untouched — a
    # "fix-referenced" verdict (commit names the finding, no substantive change)
    # is not in the legacy map and still resolves to "acknowledged".
    from audit_core.models import RemediationReview
    remediation = {"fixes": [{"findingId": "H-01", "status": "fix-referenced"}]}
    statuses = derive_statuses(remediation, RemediationReview())
    assert statuses[0].status == "acknowledged"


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
        {}, RemediationReview(),
        overrides={"X-99": {"status": "disputed", "verdict": "reject", "note": "n"}},
    )
    by_id = {s.findingId: s for s in statuses}
    assert "X-99" in by_id
    assert by_id["X-99"].status == "disputed"
    assert by_id["X-99"].verdict == "reject"


def test_signoff_blocked_by_reject_only(tmp_path: Path) -> None:
    # #1229 / #1774: a rejected fix alone blocks sign-off, even with an auditor
    # name supplied. Isolate `has_reject`: the finding is Low severity, so its
    # residual risk cannot also trip `open_high_risk` — the reject is the only
    # blocker under test.
    remediation = {"fixes": [{"findingId": "L-01", "status": "fix-identified"}]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    result = run_manual_remediation(
        tmp_path, remediation, rv.to_dict(),
        findings={"findings": [{"id": "L-01", "title": "bug", "severity": "Low"}]},
        auditor="alice",
        status_overrides={"L-01": {"status": "disputed", "verdict": "reject"}},
    )
    assert result.signoff.signed is False


def test_signoff_blocked_by_open_high_residual(tmp_path: Path) -> None:
    # #1229 / #1774: an open high/critical residual risk alone blocks sign-off,
    # even when the fix was *accepted* (no reject). Isolate `open_high_risk`: a
    # mitigated+accept status on a High finding is not skipped from the residual
    # register, and its verdict is "accept", so `has_reject` stays False — the
    # residual risk is the only blocker under test.
    remediation = {"fixes": [{"findingId": "H-01", "status": "fix-identified"}]}
    rv = run_semi_automated_remediation(tmp_path, remediation)
    result = run_manual_remediation(
        tmp_path, remediation, rv.to_dict(),
        findings={"findings": [{"id": "H-01", "title": "bug", "severity": "High"}]},
        auditor="alice",
        status_overrides={"H-01": {"status": "mitigated", "verdict": "accept"}},
    )
    assert result.signoff.signed is False


def test_derive_statuses_non_dict_override_ignored() -> None:
    # #1767: a malformed status override — a non-dict value, e.g. {"F-1": "fixed"}
    # instead of {"F-1": {"status": "fixed"}} — must not crash derive_statuses.
    # ``status-overrides.json`` is auditor-authored, so a shape slip has to honour
    # the graceful-degradation contract (ignore + carry on), not abort the
    # terminal phase with an AttributeError from `.get` on a str/list.
    from audit_core.models import RemediationReview
    remediation = {"fixes": [
        {"findingId": "H-01", "status": "fix-identified", "rootCauseAddressed": True},
    ]}
    # H-01 has a real fix, so its malformed override is ignored and it falls
    # through to normal derivation ("fixed"). X-99 is known only via a malformed
    # override, so it is dropped rather than emitted from a value we can't read.
    statuses = derive_statuses(
        remediation, RemediationReview(),
        overrides={"H-01": "fixed", "X-99": ["reject"]},
    )
    by_id = {s.findingId: s for s in statuses}
    assert by_id["H-01"].status == "fixed"
    assert by_id["H-01"].verdict == "accept"
    assert "X-99" not in by_id


def test_derive_statuses_works_without_findings_arg() -> None:
    # #1767: the dead `findings` parameter was removed (finding title/severity is
    # consumed only in derive_residual_risks). derive_statuses derives per-finding
    # status from the remediation/review alone and needs no findings argument.
    from audit_core.models import RemediationReview
    remediation = {"fixes": [
        {"findingId": "H-01", "status": "fix-identified", "rootCauseAddressed": True},
    ]}
    statuses = derive_statuses(remediation, RemediationReview())
    assert statuses[0].status == "fixed"
    assert statuses[0].verdict == "accept"


# ── #3459 — 9A and 9C must agree on the fix set by construction ───────────


class TestSignOffCannotBeReachedByANamespaceMiss:
    """9A resolves its fix set from the delivered `report.json` (ids `C-02`),
    9C built its finding metadata from p4/p7 (ids `CAND-001`). The two key
    spaces had zero overlap, so every residual risk carried `severity: ""` and
    the #1229 "open critical/high blocks sign-off" gate was dead code. A run
    leaving four Criticals unfixed signed itself off."""

    STATUSES = [
        RemediationStatus(findingId="C-01", status="acknowledged"),
        RemediationStatus(findingId="C-02", status="acknowledged"),
    ]
    #: The report finding: display id AND upstream id, which is what makes the
    #: cross-namespace lookup resolvable at all.
    REPORT = {"findings": [
        {"id": "C-01", "findingId": "F-001", "severity": "Critical",
         "title": "settleAuction is reentrant"},
        {"id": "C-02", "findingId": "F-002", "severity": "Critical",
         "title": "fee accrual floors ibRatio"},
    ]}

    def test_severity_resolves_across_the_two_id_namespaces(self) -> None:
        risks = derive_residual_risks(self.STATUSES, self.REPORT)
        assert [r.severity for r in risks] == ["Critical", "Critical"]

    def test_an_upstream_keyed_lookup_still_resolves(self) -> None:
        statuses = [RemediationStatus(findingId="F-001", status="acknowledged")]
        assert derive_residual_risks(statuses, self.REPORT)[0].severity == "Critical"

    def test_open_criticals_block_sign_off(self, tmp_path) -> None:
        result = run_manual_remediation(
            tmp_path, {"fixes": []}, {},
            findings=self.REPORT, auditor="alice", date="2026-07-08")
        assert result.signoff.signed is False

    def test_nothing_verified_is_not_a_signable_fix_review(self, tmp_path) -> None:
        # Even with no critical outstanding: "46 acknowledged, 0 verified" with
        # an empty verifiedCommitRange is not a fix review. (#3459 point 3)
        low = {"findings": [{"id": "L-01", "severity": "Low", "title": "typo"}]}
        result = run_manual_remediation(
            tmp_path, {"fixes": []}, {},
            findings=low, auditor="alice", date="2026-07-08")
        assert result.signoff.signed is False
        assert result.signoff.verifiedCommitRange == ""


# ── #3463 — a review with no diff must not assert a clean one ─────────────


class TestAReviewWithNoDiffAssertsNothing:
    def test_storage_layout_is_not_assessed_rather_than_safe(self, tmp_path) -> None:
        rv = run_semi_automated_remediation(
            tmp_path, {"fixes": [{"findingId": "C-02", "status": "no-fix-found"}]})
        assert rv.reviews[0].storageLayoutSafe is None

    def test_classification_is_unknown_rather_than_fix(self, tmp_path) -> None:
        rv = run_semi_automated_remediation(
            tmp_path, {"fixes": [{"findingId": "C-02", "status": "no-fix-found"}]})
        assert rv.reviews[0].classification == "unknown"
        assert "nothing about this fix was assessed" in rv.reviews[0].notes

    def test_not_assessed_is_not_read_as_unsafe_downstream(self, tmp_path) -> None:
        # `not review.storageLayoutSafe` treated None as "unsafe for proxy" and
        # rejected every fix on a run with no fix branch.
        rv = run_semi_automated_remediation(
            tmp_path, {"fixes": [{"findingId": "C-02", "status": "no-fix-found"}]})
        assert not any("storage layout" in n for n in rv.regressionRiskNotes)
        statuses = derive_statuses(
            {"fixes": [{"findingId": "C-02", "status": "fixed",
                        "rootCauseAddressed": True}]},
            rv)
        assert statuses[0].verdict != "reject"


# ── #3906: a hazard the fix introduced blocks `fixed` ────────────────────

_INDUCED_DIFF = """\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -8,3 +8,5 @@
 contract Vault {
     function pull(address t) external {
+        (bool ok, ) = t.call{value: 1}("");
+        require(ok);
     }
"""


def _fixed_remediation() -> dict:
    return {"fixes": [
        {"findingId": "H-01", "status": "fix-identified", "rootCauseAddressed": True,
         "commitHash": "abc123"},
    ]}


def test_fix_induced_hit_is_structured_and_blocks_fixed(tmp_path: Path) -> None:
    from unittest.mock import patch

    from audit_core.models import RemediationReview
    from audit_core.phases.p9_remediation import semi_automated_remediation as sar

    with patch.object(sar, "_fix_diff", return_value=_INDUCED_DIFF):
        review = sar.review_single_fix(
            tmp_path, _fixed_remediation()["fixes"][0], {}, {}, skip_tools=True,
        )
    rows = [(r.detector, r.file, r.line) for r in review.fixInducedFindings]
    assert rows == [("unchecked-external-call", "src/Vault.sol", 10)]
    assert review.fixInducedHits == ["unchecked-external-call"]

    statuses = derive_statuses(
        _fixed_remediation(), RemediationReview(reviews=[review]),
    )
    assert statuses[0].status == "partial"
    assert statuses[0].verdict == "reject"
    assert "unchecked-external-call at src/Vault.sol:10" in statuses[0].note


def test_fix_induced_rows_read_back_from_json_still_block_fixed() -> None:
    from audit_core.phases.p9_remediation.manual_remediation import (
        _review_from_dict,
    )
    review = _review_from_dict({"reviews": [{
        "findingId": "H-01", "classification": "fix",
        "fixInducedFindings": [{"detector": "reentrancy-eth",
                                "file": "src/Vault.sol", "line": 12,
                                "source": "rescan"}],
    }]})
    statuses = derive_statuses(_fixed_remediation(), review)
    assert statuses[0].status == "partial"


def test_empty_fix_induced_rescan_leaves_status_fixed() -> None:
    from audit_core.models import FixDiffReview, RemediationReview
    review = RemediationReview(reviews=[
        FixDiffReview(findingId="H-01", classification="fix"),
    ])
    statuses = derive_statuses(_fixed_remediation(), review)
    assert statuses[0].status == "fixed"
    assert statuses[0].verdict == "accept"
