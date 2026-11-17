"""p9 policy: a PoC re-run can hold a fix back, but is not required for `fixed`."""

from __future__ import annotations

import pytest

from audit_core.models import RemediationReview
from audit_core.phases.p9_remediation.manual_remediation import derive_statuses


def _status(**fix: object) -> str:
    row = {"findingId": "H-01", "status": "fix-identified",
           "rootCauseAddressed": True, **fix}
    return derive_statuses({"fixes": [row]}, RemediationReview())[0].status


@pytest.mark.parametrize("poc", ["", "not-runnable"])
def test_fix_without_a_poc_rerun_is_fixed(poc: str) -> None:
    assert _status(pocResult=poc, regressionResult="not-run") == "fixed"


def test_a_rerun_poc_that_still_lands_holds_the_fix_back() -> None:
    assert _status(pocResult="exploit-still-works") == "partial"


def test_a_failing_regression_suite_holds_the_fix_back() -> None:
    assert _status(pocResult="exploit-neutralised", regressionResult="fail") == "partial"
