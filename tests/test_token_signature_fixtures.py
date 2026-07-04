"""Coverage: only the bad token/signature fixtures flag (#267)."""

from __future__ import annotations

import pytest

from audit_core.phases.p3_automated_triage.signature_replay import (
    find_signature_issues,
)
from audit_core.phases.p3_automated_triage.token_assumptions import find_token_issues
from tests.token_signature_golden import GOLDEN


def _flag_count(src: str) -> int:
    return (len(find_token_issues([("F.sol", src)]))
            + len(find_signature_issues([("F.sol", src)])))


@pytest.mark.parametrize("scenario", sorted(GOLDEN))
def test_bad_fixture_flags(scenario):
    assert _flag_count(GOLDEN[scenario]["bad"]) >= 1, scenario


@pytest.mark.parametrize("scenario", sorted(GOLDEN))
def test_good_fixture_is_quiet(scenario):
    assert _flag_count(GOLDEN[scenario]["good"]) == 0, scenario


def test_every_scenario_has_both_variants():
    for scenario, pair in GOLDEN.items():
        assert pair["bad"].strip() and pair["good"].strip(), scenario
