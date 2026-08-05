"""A suite that decides nothing must not read as a clean run (#3279).

`invariantHarnesses` counts files and `totalViolations: 0` is what a healthy
campaign also reports, so the only thing distinguishing "checked everything and
found nothing" from "checked nothing" is the family-gap verdict — which was
computed and then thrown away.
"""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_harness import merge_workspace
from audit_core.phases.p5_dynamic_analysis.mutation_testing import (
    fold_into_test_results,
)
from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
    _harness_coverage,
)

# -- the verdict survives the rebuild ----------------------------------------

def _folded() -> dict:
    """A workspace as ``gen_invariants`` leaves it: the gap verdict recorded."""
    return {
        "handlerScaffolds": [{
            "contract": "Comptroller",
            "functions": ["mint"],
            "invariants": ["acc-1"],
            "encodableInvariants": 0,
            "derivedInvariants": 173,
            "familyGapSuspected": True,
            "familyGapReason": "no template matched Comptroller",
            "machineChecked": [],
            "descriptiveOnly": ["acc-1"],
            "scaffoldPath": "test/audit-core/Invariants.t.sol",
            "status": "degraded",
        }],
    }


def _rebuilt() -> dict:
    """...and as the 5B orchestrator rebuilds it: the same contract, no verdict."""
    return {
        "handlerScaffolds": [
            {"contract": "Comptroller", "functions": ["mint", "redeem"],
             "invariants": ["acc-1"], "scaffoldPath": "x.sol", "status": "generated"},
            {"contract": "CToken", "functions": ["borrow"], "invariants": [],
             "scaffoldPath": "y.sol", "status": "generated"},
        ],
        "invariantHarnesses": ["a.t.sol", "b.t.sol"],
    }


def test_family_gap_verdict_survives_a_rebuild():
    merged = merge_workspace(_folded(), _rebuilt())
    comptroller = next(
        s for s in merged["handlerScaffolds"] if s["contract"] == "Comptroller")
    assert comptroller["familyGapSuspected"] is True
    assert comptroller["derivedInvariants"] == 173
    assert comptroller["encodableInvariants"] == 0
    assert comptroller["status"] == "degraded", (
        "a rebuild that knows nothing about encodability must not relabel a "
        "degraded manifest as generated"
    )


def test_rebuild_still_wins_for_everything_else():
    """Only the gap keys are carried; new handlers must not be lost."""
    merged = merge_workspace(_folded(), _rebuilt())
    comptroller = next(
        s for s in merged["handlerScaffolds"] if s["contract"] == "Comptroller")
    assert comptroller["functions"] == ["mint", "redeem"]
    assert {s["contract"] for s in merged["handlerScaffolds"]} == {
        "Comptroller", "CToken"}
    assert merged["invariantHarnesses"] == ["a.t.sol", "b.t.sol"]


def test_contracts_without_a_prior_verdict_are_untouched():
    merged = merge_workspace(_folded(), _rebuilt())
    ctoken = next(s for s in merged["handlerScaffolds"] if s["contract"] == "CToken")
    assert "familyGapSuspected" not in ctoken


def test_no_prior_workspace_is_a_passthrough():
    assert merge_workspace(None, _rebuilt()) == _rebuilt()
    assert merge_workspace({}, _rebuilt()) == _rebuilt()
    # A prior workspace carrying no verdict must not blank anything either.
    assert merge_workspace({"handlerScaffolds": [{"contract": "Comptroller"}]},
                          _rebuilt()) == _rebuilt()


# -- the 5B.1b harnesses declare themselves scaffolds ------------------------

def test_5b1b_harnesses_are_reported_as_deciding_nothing():
    """`_INVARIANT_FN_TEMPLATE` has no assertion branch — every invariant it
    emits reverts, so this path can never decide a property."""
    cov = _harness_coverage(["a.t.sol", "b.t.sol"], [{"id": "x"}, {"id": "y"}])
    assert cov["familyGapSuspected"] is True
    assert cov["assertingHarnesses"] == 0
    assert cov["scaffoldOnlyHarnesses"] == 2
    assert cov["status"] == "scaffold-only"
    assert "UNVERIFIED, not clean" in cov["familyGapReason"]


def test_no_harnesses_reports_nothing_rather_than_a_false_gap():
    assert _harness_coverage([], []) == {}


# -- mutation adequacy is unmeasured, not zero -------------------------------

def test_planned_mutation_run_says_it_never_executed():
    """`status: planned` beside `totalMutants: 472` reads as a campaign that ran
    and killed nothing."""
    folded = fold_into_test_results({}, {
        "engine": "vertigo-rs", "status": "planned",
        "totalMutants": 472, "killed": 0, "survived": 0, "mutationScore": None,
    })
    summary = folded["mutationSummary"]
    assert summary["notRun"] is True
    assert "unmeasured, not zero" in summary["notRunReason"]


def test_a_real_campaign_is_not_flagged():
    folded = fold_into_test_results({}, {
        "engine": "vertigo-rs", "status": "run",
        "totalMutants": 10, "killed": 8, "survived": 2, "mutationScore": 0.8,
    })
    summary = folded["mutationSummary"]
    assert summary["notRun"] is False
    assert summary["notRunReason"] == ""


def test_the_two_producers_key_scaffolds_differently():
    """`gen_invariants` records the contract name, 5B records the source path.

    Matching either verbatim finds nothing — the second reason the verdict never
    survived, after the wholesale replacement.
    """
    merged = merge_workspace(_folded(), {
        "handlerScaffolds": [
            {"contract": "contracts/Comptroller.sol", "functions": ["mint"],
             "status": "generated"},
        ],
    })
    assert merged["handlerScaffolds"][0]["familyGapSuspected"] is True
    assert merged["handlerScaffolds"][0]["status"] == "degraded"
