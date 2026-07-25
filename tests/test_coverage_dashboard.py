"""Tests for the unified coverage dashboard (Phase 8, #1296)."""

from __future__ import annotations

from audit_core.models import CoverageDashboard
from audit_core.phases.p8_reporting import coverage_dashboard as cd
from audit_core.phases.p8_reporting.coverage_dashboard import (
    _contract_key,
    build_coverage_dashboard,
)
from audit_core.render import _render_coverage_dashboard

# ── sample artefacts ─────────────────────────────────────────────────────

STATIC = {
    "runs": [
        {
            "tool": "slither",
            "findings": [
                {"detector": "reentrancy-eth", "severity": "High",
                 "file": "src/Vault.sol", "line": 42},
                {"detector": "arbitrary-send", "severity": "Medium",
                 "file": "src/Router.sol", "line": 7},
            ],
        },
        {
            "tool": "aderyn",
            "findings": [
                {"detector": "unchecked-return", "severity": "Low",
                 "file": "src/Vault.sol", "line": 90},
            ],
        },
    ],
}

COVERAGE_ANALYSIS = {
    "zeroCoverage": ["src/Oracle.sol"],
    "lowBranchCoverage": [{"contract": "Router", "branch": 40}],
    "zeroCoverageFunctions": ["Oracle.peek", "Vault.skim"],
    "summary": {"mutationScore": 0.72},
}

REVIEW = {
    "accountingEquations": [{"contract": "Vault"}],
    "mevSurfaces": [{"file": "src/Router.sol"}],
    "attackChecklist": [{"contract": "Vault"}],
    "coverageGaps": {"zeroCoverageFunctions": ["Oracle.peek"]},
}

TESTS = {
    "testRuns": [
        {"method": "invariant-fuzz", "target": "Vault"},
        {"method": "unit", "target": "Router"},
    ],
}

MUTATION = {
    "mutationScore": 0.65,
    "totalMutants": 20,
    "byFile": [{"file": "src/Vault.sol", "mutants": 10, "survived": 2}],
}

MONITORING = {
    "continuousAudit": {"watchedContracts": ["Vault"]},
    "invariantCoverage": {"total": 3, "monitored": 1},
}

INVARIANT_MANIFEST = {
    "total": 3,
    "machineCheckedCount": 2,
    "descriptiveOnlyCount": 1,
    "machineChecked": ["INV-1", "INV-2"],
    "descriptiveOnly": ["INV-3"],
}


# ── contract key normalisation ───────────────────────────────────────────


def test_contract_key_normalisation() -> None:
    assert _contract_key("src/Vault.sol") == "Vault"
    assert _contract_key("Vault.sol") == "Vault"
    assert _contract_key("src/Vault.sol:Vault") == "Vault"
    assert _contract_key("Vault.deposit") == "Vault"
    assert _contract_key("Vault") == "Vault"
    assert _contract_key("") == ""
    assert _contract_key(None) == ""


# ── full build ───────────────────────────────────────────────────────────


def test_build_merges_all_tiers() -> None:
    dash = build_coverage_dashboard(
        static_analysis=STATIC,
        coverage_analysis=COVERAGE_ANALYSIS,
        review_workspace=REVIEW,
        test_results=TESTS,
        mutation_results=MUTATION,
        monitoring=MONITORING,
        invariant_manifest=INVARIANT_MANIFEST,
    )
    assert isinstance(dash, CoverageDashboard)

    by_name = {c.contract: c for c in dash.contracts}
    assert set(by_name) == {"Vault", "Router", "Oracle"}
    assert dash.totalContracts == 3

    # Vault is the fully-covered contract: every tier hit.
    vault = by_name["Vault"]
    assert vault.staticAnalyzed
    assert set(vault.detectors) == {"reentrancy-eth", "unchecked-return"}
    assert vault.manuallyReviewed
    assert set(vault.reviewLanes) == {"accounting", "attack-checklist"}
    assert vault.fuzzed and vault.invariantTested
    assert vault.mutationTested
    assert vault.monitored
    assert vault.tiersCovered == 6
    assert vault.missingTiers == []
    assert vault.priority == ""
    assert "Vault" in dash.fullyCovered

    # Oracle is only known as zero-coverage → uncovered, high-priority gap
    # (critical + missing fuzz/invariant).
    oracle = by_name["Oracle"]
    assert oracle.tiersCovered == 0
    assert "Oracle" in dash.uncovered
    assert oracle.priority == "high"

    # Router: static + manual (mev) only.
    router = by_name["Router"]
    assert router.staticAnalyzed and router.manuallyReviewed
    assert router.reviewLanes == ["mev"]
    assert not router.fuzzed and not router.mutationTested

    # Detectors + tier totals + score.
    assert set(dash.detectorsRun) == {
        "slither", "aderyn", "reentrancy-eth", "arbitrary-send", "unchecked-return",
    }
    assert dash.tierTotals.staticAnalyzed == 2  # Vault, Router
    assert dash.tierTotals.monitored == 1
    assert dash.mutationScore == 0.65

    # Invariant summary folds the #1308 split.
    assert dash.invariants.total == 3
    assert dash.invariants.machineCheckedCount == 2
    assert dash.invariants.descriptiveOnlyCount == 1
    assert dash.invariants.monitored == 1

    # Gaps sorted high-priority first; zero-coverage functions unioned.
    assert dash.gaps
    assert dash.gaps[0].priority == "high"
    assert set(dash.zeroCoverageFunctions) == {"Oracle.peek", "Vault.skim"}


def test_build_degrades_on_empty_inputs() -> None:
    dash = build_coverage_dashboard()
    assert dash.totalContracts == 0
    assert dash.contracts == []
    assert dash.gaps == []
    assert dash.mutationScore is None
    assert dash.tiers == list(dash.to_dict()["tiers"])
    # to_dict round-trips cleanly to JSON-able primitives.
    assert isinstance(dash.to_dict(), dict)


def test_mutation_score_falls_back_to_coverage_analysis() -> None:
    dash = build_coverage_dashboard(
        coverage_analysis=COVERAGE_ANALYSIS,
        mutation_results={"totalMutants": 0, "byFile": []},
    )
    assert dash.mutationScore == 0.72


def test_invariant_summary_falls_back_to_monitoring() -> None:
    dash = build_coverage_dashboard(monitoring=MONITORING)
    assert dash.invariants.total == 3
    assert dash.invariants.monitored == 1


# ── #1785: mutation-score N/A vs real-0.0 guard ─────────────────────────────


def test_mutation_score_zero_float_with_zero_mutants_is_none() -> None:
    # #1785: a float 0.0 with zero mutants means "not measured", not a real 0%
    # score. It must null (N/A), regardless of the score's numeric type. No
    # coverage-analysis fallback is supplied, so the result stays None.
    dash = build_coverage_dashboard(
        mutation_results={"mutationScore": 0.0, "totalMutants": 0, "byFile": []},
    )
    assert dash.mutationScore is None


def test_mutation_score_int_zero_with_zero_mutants_is_none() -> None:
    # #1785: the pre-existing integer-0 / zero-mutant case must still null.
    dash = build_coverage_dashboard(
        mutation_results={"mutationScore": 0, "totalMutants": 0, "byFile": []},
    )
    assert dash.mutationScore is None


def test_mutation_score_zero_with_real_mutants_is_kept() -> None:
    # #1785: 0.0 with mutants actually run IS a real measurement (0% killed) —
    # dropping the int-only qualifier must not over-null this case.
    dash = build_coverage_dashboard(
        mutation_results={"mutationScore": 0.0, "totalMutants": 12, "byFile": []},
    )
    assert dash.mutationScore == 0.0


# ── #1785: _invariant_summary degrades on non-numeric counts ────────────────


def test_invariant_summary_degrades_on_non_numeric_manifest_total() -> None:
    # #1785 nit: a non-numeric ``total`` must degrade, not raise; it falls back
    # to len(machineChecked)+len(descriptiveOnly).
    dash = build_coverage_dashboard(
        invariant_manifest={
            "total": "lots",
            "machineChecked": ["INV-1"],
            "descriptiveOnly": ["INV-2", "INV-3"],
        },
    )
    assert dash.invariants.total == 3
    assert dash.invariants.machineCheckedCount == 1
    assert dash.invariants.descriptiveOnlyCount == 2


def test_invariant_summary_degrades_on_non_numeric_monitoring_counts() -> None:
    # #1785 nit: non-numeric monitoring counts degrade to 0 without raising,
    # while numeric strings still coerce.
    dash = build_coverage_dashboard(
        monitoring={"invariantCoverage": {"total": "three", "monitored": "1"}},
    )
    assert dash.invariants.total == 0
    assert dash.invariants.monitored == 1


# ── render ───────────────────────────────────────────────────────────────


def test_render_produces_matrix() -> None:
    dash = build_coverage_dashboard(
        static_analysis=STATIC,
        coverage_analysis=COVERAGE_ANALYSIS,
        review_workspace=REVIEW,
        test_results=TESTS,
        mutation_results=MUTATION,
        monitoring=MONITORING,
        invariant_manifest=INVARIANT_MANIFEST,
    )
    md = _render_coverage_dashboard(dash.to_dict())
    assert "# Coverage" in md
    assert "Coverage Matrix" in md
    assert "Vault" in md
    assert "Gaps" in md
    assert "Static" in md and "Monitored" in md


# ── Phase 5 review: placeholder runs are not exercise (#2241) ────────────


def test_carried_forward_placeholders_do_not_claim_coverage():
    # `carry_forward_workspace` emits SuiteRuns with result "configured" /
    # "generated" / "pending" precisely to preserve a PLAN that never executed,
    # but the tier was decided from `method` alone — so with no fuzzer installed
    # p8 told the client `Vault: fuzzed=True, invariantTested=True` for a
    # campaign that never ran. (#2241)
    contracts: dict = {}
    cd._scan_tests({"testRuns": [
        {"method": "invariant-fuzz", "tool": "echidna", "target": "Vault",
         "result": "configured"},
        {"method": "invariant-fuzz", "tool": "foundry-invariant", "target": "Vault",
         "result": "generated"},
        {"method": "invariant-fuzz", "tool": "triage", "target": "Vault",
         "result": "pending"},
    ]}, contracts)
    assert contracts == {} or not contracts["Vault"].fuzzed


def test_a_real_run_still_counts():
    contracts: dict = {}
    cd._scan_tests({"testRuns": [
        {"method": "invariant-fuzz", "tool": "forge", "target": "Vault",
         "result": "pass"},
    ]}, contracts)
    assert contracts["Vault"].fuzzed is True
    assert contracts["Vault"].invariantTested is True


def test_undecided_runs_do_not_count():
    contracts: dict = {}
    cd._scan_tests({"testRuns": [
        {"method": "symbolic", "tool": "halmos", "target": "Vault",
         "result": "inconclusive"},
        {"method": "invariant-fuzz", "tool": "forge", "target": "Vault",
         "result": "timeout"},
    ]}, contracts)
    assert contracts == {} or not contracts["Vault"].fuzzed


# ── #2485: review lanes must key off fields a 4B producer really writes ──────


def test_review_lane_fields_all_exist_on_review_workspace() -> None:
    # The lane table scanned `accessControlMatrix`, a key no producer has ever
    # written (ReviewWorkspace has no such field), so the access-control tag was
    # unreachable dead wiring while real 4B output went unread. Every scanned
    # field must be a genuine ReviewWorkspace key or its lane silently never
    # appears in coverage.json. (#2485)
    from dataclasses import fields as dc_fields

    from audit_core.models import ReviewWorkspace

    ws_fields = {f.name for f in dc_fields(ReviewWorkspace)}
    for field_name, _key_field, _lane in cd._REVIEW_LANE_FIELDS:
        assert field_name in ws_fields, field_name


def test_fuzz_scaffolds_tag_the_review_lane() -> None:
    # `fuzzScaffolds` is a key 4B.5 actually writes and FuzzScaffold carries a
    # `contract`, but the dashboard never read it — a contract whose only p4
    # output was a generated harness scaffold read as never reviewed. (#2485)
    contracts: dict = {}
    cd._scan_review({"fuzzScaffolds": [
        {"contract": "Vault", "tool": "echidna", "scaffoldPath": "h/Vault.sol"},
    ]}, contracts)
    assert contracts["Vault"].manuallyReviewed is True
    assert contracts["Vault"].reviewLanes == {"fuzz-scaffold"}
    # A scaffold is not an executed run: the fuzz/invariant tiers stay off.
    assert contracts["Vault"].fuzzed is False
    assert contracts["Vault"].invariantTested is False


def test_diff_targets_tag_known_contracts_from_modified_files() -> None:
    # DiffTarget has no `file` key — the changed paths live in the list-valued
    # `modifiedFiles` — so 4B.2's fork-diff loci contributed no coverage signal
    # at all. (#2485)
    dash = build_coverage_dashboard(
        static_analysis=STATIC,
        review_workspace={"diffTargets": [
            {"reference": "lib/oz", "modifiedFiles": ["lib/oz/src/Vault.sol"]},
        ]},
    )
    vault = {c.contract: c for c in dash.contracts}["Vault"]
    assert "fork-diff" in vault.reviewLanes
    assert vault.manuallyReviewed is True


def test_diff_targets_do_not_seed_rows_for_out_of_scope_deps() -> None:
    # A diff target's paths point into a vendored dependency: seeding a matrix
    # row from one would invent an "uncovered contract" gap for code nobody was
    # asked to audit, which costs the auditor exactly what a false alarm
    # costs. (#2485)
    dash = build_coverage_dashboard(
        static_analysis=STATIC,
        review_workspace={"diffTargets": [
            {"reference": "lib/oz", "modifiedFiles": ["lib/oz/src/ERC20.sol", None]},
        ]},
    )
    assert "ERC20" not in {c.contract for c in dash.contracts}
    assert "ERC20" not in dash.uncovered


def test_malformed_diff_targets_degrade() -> None:
    # A null/non-list `modifiedFiles` (or a non-dict entry) must degrade, not
    # raise — p8 assembles the report from whatever p4 managed to write. (#2485)
    contracts: dict = {}
    cd._scan_diff_targets(
        {"diffTargets": ["oops", {"modifiedFiles": None}, {}]}, contracts,
    )
    assert contracts == {}
