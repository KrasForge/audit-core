"""p9: two tools that reported on a fix that does not exist.

From Web3Bugs 039 (Swivel, Code4rena 2021-09), a completed contest with no fix
branch and no remediation commit:

- **#3542** — both upstream tools handled the absence honestly
  (``no-fix-found`` x37, ``"no diff was available"`` x37). ``derive_statuses``
  then read a pessimistic default as a measurement and produced
  ``partial / reject / "regression suite fails after the fix"`` for all 37 —
  asserting at once that a fix exists, that it was applied, and that it broke
  the tests. It is the worst direction to be wrong in on a real engagement,
  because a client reading it goes looking for a regression they introduced.
- **#3543** — ``autofix_patch`` emitted ``safeTransfer`` rewrites into a tree
  with zero external Solidity dependencies, so the patch cannot compile, and
  touched only ``transfer`` while the finding that loses money is at a
  ``transferFrom``.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import RemediationReview
from audit_core.phases.p9_remediation.autofix_patch import (
    build_autofix_patch,
    safeerc20_available,
)
from audit_core.phases.p9_remediation.manual_remediation import (
    _remediation_from_dict,
    derive_statuses,
)

# ── #3542 — an unset default is not a measurement ──────────────────────


def _no_fix_remediation(regression: str = "fail") -> dict:
    return {"fixes": [
        {"findingId": "H-03", "status": "no-fix-found",
         "rootCauseAddressed": False, "regressionResult": regression},
    ]}


class TestNoFixFound:

    def test_no_fix_is_acknowledged_not_partial(self):
        statuses = derive_statuses(_no_fix_remediation(), RemediationReview())
        assert [s.status for s in statuses] == ["acknowledged"], (
            "there is no fix; 'partial' asserts one exists and was applied"
        )

    def test_no_fix_is_never_rejected(self):
        statuses = derive_statuses(_no_fix_remediation(), RemediationReview())
        assert statuses[0].verdict == "", (
            "rejecting a fix that does not exist is a fabricated claim about "
            "work the client never did"
        )

    def test_the_regression_note_is_not_fabricated(self):
        statuses = derive_statuses(_no_fix_remediation(), RemediationReview())
        assert "regression suite fails" not in statuses[0].note

    def test_a_real_regression_failure_still_rejects(self):
        """The gate is not removed: a fix that DOES exist and breaks the suite
        is still partial/reject."""
        remediation = {"fixes": [
            {"findingId": "H-03", "status": "fix-identified",
             "rootCauseAddressed": True, "regressionResult": "fail"},
        ]}
        statuses = derive_statuses(remediation, RemediationReview())
        assert statuses[0].status == "partial"
        assert statuses[0].verdict == "reject"
        assert "regression suite fails" in statuses[0].note

    def test_a_still_reproducing_poc_on_a_real_fix_still_rejects(self):
        remediation = {"fixes": [
            {"findingId": "H-03", "status": "fix-identified",
             "rootCauseAddressed": True, "pocResult": "exploit-still-works"},
        ]}
        statuses = derive_statuses(remediation, RemediationReview())
        assert statuses[0].verdict == "reject"

    # ── #3701 — an "incomplete fix" on a fix that does not exist ──────────
    #
    # With no fix branch, 9B.3's cross-ref has nothing "touched", so it flags
    # every same-category location (including audit-core's own PoC scaffolds) as
    # "still present" and sets `incompleteFix`. Reading that as `partial/reject`
    # manufactures a "rejected, require rework" letter for a fix no one wrote.

    def _no_fix_with_incomplete_review(self) -> tuple:
        from audit_core.models import FixDiffReview
        review = RemediationReview(reviews=[FixDiffReview(
            findingId="M-01", incompleteFix=True,
            incompleteFixLocations=[
                "audit-tests/audit-core-poc/Exploit_CAND_002.t.sol.scaffold"],
        )])
        remediation = {"fixes": [
            {"findingId": "M-01", "status": "no-fix-found",
             "rootCauseAddressed": False},
        ]}
        return remediation, review

    def test_no_fix_with_incomplete_flag_is_acknowledged(self):
        remediation, review = self._no_fix_with_incomplete_review()
        statuses = derive_statuses(remediation, review)
        assert statuses[0].status == "acknowledged", (
            "a fix that does not exist cannot be an 'incomplete' one"
        )

    def test_no_fix_with_incomplete_flag_is_never_rejected(self):
        remediation, review = self._no_fix_with_incomplete_review()
        statuses = derive_statuses(remediation, review)
        assert statuses[0].verdict == "", (
            "'rejected, require rework' asserts a fix was submitted and failed"
        )

    def test_a_real_incomplete_fix_still_rejects(self):
        # The gate is not removed: a fix that DOES exist but left the pattern
        # elsewhere is still partial/reject.
        from audit_core.models import FixDiffReview
        review = RemediationReview(reviews=[FixDiffReview(
            findingId="H-03", incompleteFix=True,
            incompleteFixLocations=["src/Router.sol"],
        )])
        remediation = {"fixes": [
            {"findingId": "H-03", "status": "fix-identified",
             "rootCauseAddressed": True},
        ]}
        statuses = derive_statuses(remediation, review)
        assert statuses[0].status == "partial"
        assert statuses[0].verdict == "reject"

    def test_the_suite_records_not_run_rather_than_a_pessimistic_default(self):
        from audit_core.phases.p9_remediation.automated_remediation import (
            REGRESSION_NOT_RUN,
            _run_regression_suite,
        )
        # No foundry.toml in a bare tmp dir, so the suite cannot run.
        assert _run_regression_suite(Path("/tmp"), skip_tools=True) == (
            REGRESSION_NOT_RUN)
        assert REGRESSION_NOT_RUN not in ("pass", "fail")


def test_finalize_preserves_the_fix_order():
    """#3542 — 9C rebuilds remediation.json from a subset of its own fields, so
    9A.6's `mitigationPriority` came back empty on every finalize. Same shape as
    the visualizations clobber (#3504)."""
    rem = _remediation_from_dict({
        "fixes": [],
        "mitigationPriority": [{"findingId": "H-03", "rank": 1,
                                "source": "severity"}],
        "mitigationPriorityNotes": "ordered by severity then blast radius",
    })
    assert len(rem.mitigationPriority) == 1
    assert rem.mitigationPriorityNotes.startswith("ordered by")


def test_a_review_that_assessed_nothing_is_degraded(tmp_path):
    from audit_core.phases.p9_remediation.semi_automated_remediation import (
        run_semi_automated_remediation,
    )
    review = run_semi_automated_remediation(tmp_path, _no_fix_remediation())
    assert review.reviews, "the rows still exist"
    assert review.degraded is True, (
        "37 rows each saying 'nothing about this fix was assessed' is not a "
        "clean review"
    )


# ── #3543 — a patch that cannot compile is not a fix ────────────────────


_SWIVEL = """
pragma solidity 0.8.4;
import './Erc20.sol';
contract Swivel {
    function initiate(address u, uint256 a) external {
        Erc20(u).transferFrom(msg.sender, address(this), a);
        Erc20(u).transfer(msg.sender, a);
    }
}
"""

_REPORT = {"findings": [{
    "id": "H-03",
    "affectedCode": "Swivel.sol:169",
    "title": "unchecked ERC-20 return value",
    "description": "the return value is discarded on a false-returning token",
}]}


class TestAutofixDependencyGap:

    def test_transferfrom_is_rewritten_too(self):
        result = build_autofix_patch(_REPORT, [("Swivel.sol", _SWIVEL)],
                                     skip_tools=True)
        assert "unsafe-to-safe-transfer-from" in result.rulesFired, (
            "transferFrom is where allowance-based theft lives, and it is the "
            "site that actually loses funds here"
        )
        assert "safeTransferFrom" in result.patches[0].diff

    def test_a_missing_dependency_is_named(self):
        result = build_autofix_patch(_REPORT, [("Swivel.sol", _SWIVEL)],
                                     skip_tools=True)
        assert result.dependencyGap, (
            "applied as emitted this patch does not compile: safeTransfer is "
            "not a member of a bare Erc20 interface"
        )
        assert "SafeERC20" in result.dependencyGap
        assert "does NOT compile" in result.dependencyGap

    def test_no_gap_when_safeerc20_is_reachable(self):
        source = _SWIVEL.replace(
            "import './Erc20.sol';",
            "import './Erc20.sol';\nimport '@openzeppelin/token/ERC20/utils/"
            "SafeERC20.sol';\nusing SafeERC20 for Erc20;")
        result = build_autofix_patch(_REPORT, [("Swivel.sol", source)],
                                     skip_tools=True)
        assert result.dependencyGap == ""

    def test_availability_is_detected_from_any_of_three_shapes(self):
        assert safeerc20_available([("a.sol", "import 'x/SafeERC20.sol';")])
        assert safeerc20_available([("a.sol", "using SafeERC20 for IERC20;")])
        assert safeerc20_available([("a.sol", "library SafeERC20 { }")])
        assert not safeerc20_available([("a.sol", "contract V {}")])
        assert not safeerc20_available(None)

    def test_an_uncompiled_patch_is_labelled_a_suggestion(self):
        result = build_autofix_patch(_REPORT, [("Swivel.sol", _SWIVEL)],
                                     skip_tools=True)
        assert result.compiled == "not-attempted"
        assert "NOT compiled" in result.notes, (
            "an emitted patch that was never compiled is a suggestion, and "
            "presenting it as a fix is the claim this stops"
        )
