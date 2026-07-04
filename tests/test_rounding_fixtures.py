"""Coverage test: only the bad rounding fixtures flag (#239)."""

from __future__ import annotations

import pytest

from audit_core.phases.p3_automated_triage.rounding_scan import (
    classify_rounding,
    find_precision_shapes,
)
from tests.rounding_golden import GOLDEN


def _flag_count(src: str) -> int:
    return len(classify_rounding(src, "F.sol")) + len(find_precision_shapes(src, "F.sol"))


@pytest.mark.parametrize("scenario", sorted(GOLDEN))
def test_bad_fixture_flags(scenario):
    assert _flag_count(GOLDEN[scenario]["bad"]) >= 1, scenario


@pytest.mark.parametrize("scenario", sorted(GOLDEN))
def test_good_fixture_is_quiet(scenario):
    assert _flag_count(GOLDEN[scenario]["good"]) == 0, scenario


def test_every_scenario_has_both_variants():
    for scenario, pair in GOLDEN.items():
        assert pair["bad"].strip() and pair["good"].strip(), scenario


def test_findings_land_in_static_analysis():
    from audit_core.phases.p3_automated_triage.rounding_scan import (
        fold_into_static_analysis,
        scan_findings,
    )

    bad_sources = [(f"{k}.sol", v["bad"]) for k, v in GOLDEN.items()]
    findings = scan_findings(bad_sources)
    assert findings
    data = fold_into_static_analysis(None, findings)
    assert data["runs"][-1]["findings"]
