"""Coverage: only the bad reentrancy fixtures flag (#261)."""

from __future__ import annotations

import pytest

from audit_core.phases.p3_automated_triage.reentrancy_pass import run_reentrancy_pass
from tests.reentrancy_golden import GOLDEN


def _findings(src: str):
    return run_reentrancy_pass([("F.sol", src)])


@pytest.mark.parametrize("scenario", sorted(GOLDEN))
def test_bad_fixture_flags(scenario):
    assert _findings(GOLDEN[scenario]["bad"]), scenario


@pytest.mark.parametrize("scenario", sorted(GOLDEN))
def test_good_fixture_is_quiet(scenario):
    assert _findings(GOLDEN[scenario]["good"]) == [], scenario


def test_read_only_scenario_flags_read_only_kind():
    kinds = {f.kind for f in _findings(GOLDEN["read-only"]["bad"])}
    assert "read-only" in kinds


def test_cross_function_scenario_flags_cross_function_kind():
    kinds = {f.kind for f in _findings(GOLDEN["cross-function"]["bad"])}
    assert "cross-function" in kinds


def test_partial_lock_still_flags():
    # a lock on one entry point but not its pair does not make it safe
    assert _findings(GOLDEN["cross-function-partial-lock"]["bad"])
