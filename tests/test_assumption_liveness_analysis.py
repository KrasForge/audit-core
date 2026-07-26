"""Tests for Phase 2.9 — Assumption Liveness Analysis."""
from __future__ import annotations

import json

import pytest

from audit_core.models import (
    AssumptionLedgerRow,
    AssumptionLivenessInput,
    AssumptionLivenessReport,
    LivenessScenario,
    OperationalBurden,
    RecoveryPath,
)
from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
    _SCENARIO_GENERATORS,
    PHASE,
    _classify_dependency,
    _classify_detectability,
    _classify_impact,
    _classify_recoverability,
    _gen_no_traffic,
    _render_markdown,
    _validate_input,
    analyze_assumption_liveness,
    build_ledger,
    compute_risk_summary,
    import_assumption_records_from_artifacts,
    import_assumptions_from_artifacts,
)

# ── Fixtures ─────────────────────────────────────────────────────────


@pytest.fixture()
def verified_input():
    """All assumptions verified — healthy protocol."""
    return AssumptionLivenessInput(
        manualAssumptions=["Oracle price feed updated every 60 seconds"],
        environmentAssumptions=["Gas price stays below 500 gwei"],
        configDependencies=["Config threshold set to 100"],
        externalActorAssumptions=["Relayer submits messages within 10 minutes"],
        timingAssumptions=["Deadline of 24 hours for claim"],
        feeAssumptions=["Executor bounty covers gas cost"],
        protocol="test-protocol",
        annotations={
            "A-001:status": "verified",
            "A-002:status": "verified",
            "A-003:status": "verified",
            "A-004:status": "verified",
            "A-005:status": "verified",
            "A-006:status": "verified",
        },
    )


@pytest.fixture()
def permissionless_recovery_input():
    """Assumption violated but permissionless recovery exists."""
    return AssumptionLivenessInput(
        environmentAssumptions=[
            "Receiver clears pending inbound messages promptly",
        ],
    )


@pytest.fixture()
def privileged_recovery_input():
    """Assumption violated with privileged recovery only."""
    return AssumptionLivenessInput(
        externalActorAssumptions=[
            "DVN verifier quorum of 3-of-5 is always available",
        ],
    )


@pytest.fixture()
def stale_archive_input():
    """Stale / archived / restoration case."""
    return AssumptionLivenessInput(
        timingAssumptions=[
            "Historical state is archived but restorable from snapshot",
        ],
    )


@pytest.fixture()
def mitigated_input():
    """False-positive control: weird condition fully mitigated."""
    return AssumptionLivenessInput(
        environmentAssumptions=[
            "Block time remains approximately 12 seconds",
        ],
        annotations={
            "Block time remains approximately 12 seconds:status": "verified",
        },
    )


@pytest.fixture()
def full_input():
    """Rich input with assumptions from many sources."""
    return AssumptionLivenessInput(
        manualAssumptions=[
            "Oracle price feed is always fresh",
            "Protocol admin is available 24/7",
        ],
        environmentAssumptions=[
            "Gas price stays below 500 gwei",
            "Block time remains ~12 seconds",
        ],
        configDependencies=[
            "Config threshold cannot be changed mid-flight",
            "Quorum parameter is 3-of-5 signers",
        ],
        externalActorAssumptions=[
            "Executor relays messages within 10 minutes",
            "DVN verifier quorum always available",
        ],
        timingAssumptions=[
            "Message expiry is 7 days",
            "Archived state restorable from snapshot",
        ],
        feeAssumptions=[
            "Executor bounty ≥ 2x gas cost at current gas price",
            "Gas estimation captures full callback cost",
        ],
        protocol="layerzero",
    )


@pytest.fixture()
def stale_price_input():
    """Input triggering the stale-price-feed scenario."""
    return AssumptionLivenessInput(
        externalActorAssumptions=[
            "Chainlink price feed updated every heartbeat interval",
        ],
    )


@pytest.fixture()
def config_midflight_input():
    """Input triggering config-change-midflight."""
    return AssumptionLivenessInput(
        configDependencies=[
            "Config parameter cannot change while operations are in-flight",
        ],
    )


@pytest.fixture()
def executor_input():
    """Input triggering mispriced-executor."""
    return AssumptionLivenessInput(
        feeAssumptions=[
            "Executor bounty covers gas cost plus margin",
        ],
    )


@pytest.fixture()
def simulation_input():
    """Input triggering simulation-footprint-omission."""
    return AssumptionLivenessInput(
        feeAssumptions=[
            "Gas estimation captures full simulation footprint",
        ],
    )


@pytest.fixture()
def quorum_input():
    """Input triggering quorum-change-pending-jobs."""
    return AssumptionLivenessInput(
        configDependencies=[
            "Quorum threshold does not change while jobs are pending",
        ],
    )


@pytest.fixture()
def no_traffic_input():
    """Input triggering no-traffic-extended."""
    return AssumptionLivenessInput(
        timingAssumptions=[
            "Protocol sees regular traffic activity every hour",
        ],
    )


# ── Model defaults ──────────────────────────────────────────────────


class TestModels:
    def test_recovery_path_defaults(self):
        rp = RecoveryPath()
        assert rp.permissionless is False
        assert rp.steps == []

    def test_operational_burden_defaults(self):
        ob = OperationalBurden()
        assert ob.operatorActions == []
        assert ob.requiresGovernance is False

    def test_ledger_row_defaults(self):
        r = AssumptionLedgerRow()
        assert r.status == "unverified"
        assert r.permissionlessRecovery is False

    def test_liveness_scenario_defaults(self):
        s = LivenessScenario()
        assert s.severity == "medium"
        assert s.triggeringAssumptions == []

    def test_input_defaults(self):
        i = AssumptionLivenessInput()
        assert i.manualAssumptions == []
        assert i.annotations == {}

    def test_report_to_dict(self):
        r = AssumptionLivenessReport()
        d = r.to_dict()
        assert "ledger" in d
        assert "scenarios" in d

    def test_report_json_roundtrip(self):
        r = AssumptionLivenessReport(riskSummary="test-risk")
        s = json.dumps(r.to_dict())
        d = json.loads(s)
        assert d["riskSummary"] == "test-risk"


# ── Phase constant ───────────────────────────────────────────────────


class TestPhase:
    def test_phase_value(self):
        assert PHASE == "2.9"


# ── Classification helpers ───────────────────────────────────────────


class TestClassification:
    def test_dependency_environment(self):
        assert _classify_dependency("Gas price fluctuates") == "environment"

    def test_dependency_config(self):
        assert _classify_dependency("Config parameter changes") == "config"

    def test_dependency_external_actor(self):
        assert _classify_dependency("Oracle provides fresh data") == "external-actor"

    def test_dependency_timing(self):
        assert _classify_dependency("Deadline expires after 24h") == "timing"

    def test_dependency_fee(self):
        assert _classify_dependency("Fee is paid by sender") == "fee"

    def test_dependency_unknown(self):
        assert _classify_dependency("Something vague") == "unknown"

    def test_impact_liveness(self):
        assert _classify_impact("Protocol halts and is stuck") == "liveness-failure"

    def test_block_substring_not_liveness(self):
        # #982: bare "block" must not mislabel timestamp/block-production/
        # blocklisting assumptions as liveness-failure.
        assert _classify_impact("block.timestamp is accurate") != "liveness-failure"
        assert _classify_impact("Block production rate is stable") != "liveness-failure"
        assert _classify_impact("blocklisting is applied to users") != "liveness-failure"
        # A genuine "blocked" assumption is still liveness.
        assert _classify_impact("user funds are blocked") == "liveness-failure"

    def test_impact_operational(self):
        assert _classify_impact("Requires manual operator intervention") == "operational-friction"

    def test_impact_ux(self):
        assert _classify_impact("Users experience delays") == "ux-degradation"

    def test_impact_exploit(self):
        assert _classify_impact("Attacker can drain funds") == "exploitability"

    def test_detectability_observable(self):
        assert _classify_detectability("Emit event on failure") == "observable"

    def test_detectability_hard(self):
        assert _classify_detectability("Silent gradual accumulation") == "hard-to-detect"

    def test_detectability_moderate(self):
        assert _classify_detectability("Something happens") == "moderate"

    def test_recoverability_irrecoverable(self):
        assert _classify_recoverability("Permanent loss") == "irrecoverable"

    def test_recoverability_privileged(self):
        assert _classify_recoverability("Admin must intervene") == "privileged-recovery"

    def test_recoverability_permissionless(self):
        assert _classify_recoverability("Auto-retry mechanism") == "permissionless-recovery"

    def test_recoverability_uncertain(self):
        assert _classify_recoverability("Unknown outcome") == "uncertain"


# ── Ledger builder ───────────────────────────────────────────────────


class TestLedgerBuilder:
    def test_builds_rows(self, verified_input):
        ledger = build_ledger(verified_input)
        assert len(ledger) == 6

    def test_ids_sequential(self, verified_input):
        ledger = build_ledger(verified_input)
        ids = [r.id for r in ledger]
        assert ids == ["A-001", "A-002", "A-003", "A-004", "A-005", "A-006"]

    def test_source_labels(self, verified_input):
        ledger = build_ledger(verified_input)
        sources = {r.source for r in ledger}
        assert "manual" in sources
        assert "environment" in sources
        assert "config" in sources

    def test_status_from_annotation(self, verified_input):
        ledger = build_ledger(verified_input)
        for r in ledger:
            assert r.status == "verified"

    def test_empty_statements_skipped(self):
        inp = AssumptionLivenessInput(manualAssumptions=["valid", "", "  "])
        ledger = build_ledger(inp)
        assert len(ledger) == 1

    def test_owner_inferred(self, full_input):
        ledger = build_ledger(full_input)
        owners = {r.owner for r in ledger}
        assert len(owners) >= 2

    def test_dependency_type_assigned(self, full_input):
        ledger = build_ledger(full_input)
        types = {r.dependencyType for r in ledger}
        assert len(types) >= 3

    def test_what_breaks_populated(self, full_input):
        ledger = build_ledger(full_input)
        for r in ledger:
            assert r.whatBreaksIfFalse

    def test_who_pays_populated(self, full_input):
        ledger = build_ledger(full_input)
        for r in ledger:
            assert r.whoPaysRecoveryCost


# ── All assumptions verified ─────────────────────────────────────────


class TestVerifiedAssumptions:
    def test_all_verified_status(self, verified_input):
        report = analyze_assumption_liveness(verified_input)
        for r in report.ledger:
            assert r.status == "verified"

    def test_produces_scenarios(self, verified_input):
        report = analyze_assumption_liveness(verified_input)
        assert len(report.scenarios) >= 1

    def test_risk_summary(self, verified_input):
        report = analyze_assumption_liveness(verified_input)
        assert report.riskSummary


# ── Permissionless recovery ──────────────────────────────────────────


class TestPermissionlessRecovery:
    def test_receiver_never_clears(self, permissionless_recovery_input):
        report = analyze_assumption_liveness(permissionless_recovery_input)
        ids = {s.id for s in report.scenarios}
        assert "receiver-never-clears" in ids

    def test_recovery_is_permissionless(self, permissionless_recovery_input):
        report = analyze_assumption_liveness(permissionless_recovery_input)
        sc = [s for s in report.scenarios if s.id == "receiver-never-clears"]
        assert sc[0].recoveryPath.permissionless is True


# ── Privileged recovery only ─────────────────────────────────────────


class TestPrivilegedRecovery:
    def test_partial_verifier(self, privileged_recovery_input):
        report = analyze_assumption_liveness(privileged_recovery_input)
        ids = {s.id for s in report.scenarios}
        assert "partial-verifier-participation" in ids

    def test_recovery_requires_role(self, privileged_recovery_input):
        report = analyze_assumption_liveness(privileged_recovery_input)
        sc = [s for s in report.scenarios if s.id == "partial-verifier-participation"]
        assert sc[0].recoveryPath.permissionless is False
        assert sc[0].recoveryPath.requiredRole

    def test_requires_governance(self, privileged_recovery_input):
        report = analyze_assumption_liveness(privileged_recovery_input)
        sc = [s for s in report.scenarios if s.id == "partial-verifier-participation"]
        assert sc[0].operationalBurden.requiresGovernance is True


# ── Stale / archived / restoration case ──────────────────────────────


class TestStaleArchive:
    def test_archived_scenario_detected(self, stale_archive_input):
        report = analyze_assumption_liveness(stale_archive_input)
        ids = {s.id for s in report.scenarios}
        assert "archived-restorable-state" in ids

    def test_restoration_cost_high(self, stale_archive_input):
        report = analyze_assumption_liveness(stale_archive_input)
        sc = [s for s in report.scenarios if s.id == "archived-restorable-state"]
        assert "high" in sc[0].recoveryPath.estimatedCost.lower()


# ── False-positive control (mitigated) ───────────────────────────────


class TestFalsePositiveControl:
    def test_verified_assumption_still_in_ledger(self, mitigated_input):
        """Verified assumption is recorded but status reflects verified."""
        report = analyze_assumption_liveness(mitigated_input)
        assert len(report.ledger) == 1
        assert report.ledger[0].status == "verified"

    def test_no_critical_scenarios_for_verified(self, mitigated_input):
        """No critical/high scenarios for a simple verified env assumption."""
        report = analyze_assumption_liveness(mitigated_input)
        critical = [s for s in report.scenarios if s.severity in ("critical", "high")]
        assert len(critical) == 0


# ── Specific scenario generators ─────────────────────────────────────


class TestScenarioGenerators:
    def test_generator_count(self):
        assert len(_SCENARIO_GENERATORS) >= 10

    def test_stale_price_feed(self, stale_price_input):
        report = analyze_assumption_liveness(stale_price_input)
        ids = {s.id for s in report.scenarios}
        assert "stale-price-feed" in ids

    def test_stale_price_critical(self, stale_price_input):
        report = analyze_assumption_liveness(stale_price_input)
        sc = [s for s in report.scenarios if s.id == "stale-price-feed"]
        assert sc[0].severity == "critical"

    def test_config_midflight(self, config_midflight_input):
        report = analyze_assumption_liveness(config_midflight_input)
        ids = {s.id for s in report.scenarios}
        assert "config-change-midflight" in ids

    def test_mispriced_executor(self, executor_input):
        report = analyze_assumption_liveness(executor_input)
        ids = {s.id for s in report.scenarios}
        assert "mispriced-executor" in ids

    def test_simulation_footprint(self, simulation_input):
        report = analyze_assumption_liveness(simulation_input)
        ids = {s.id for s in report.scenarios}
        assert "simulation-footprint-omission" in ids

    def test_quorum_change_pending(self, quorum_input):
        report = analyze_assumption_liveness(quorum_input)
        ids = {s.id for s in report.scenarios}
        assert "quorum-change-pending-jobs" in ids

    def test_no_traffic(self, no_traffic_input):
        report = analyze_assumption_liveness(no_traffic_input)
        ids = {s.id for s in report.scenarios}
        assert "no-traffic-extended" in ids


# ── Scenario properties ─────────────────────────────────────────────


class TestScenarioProperties:
    def test_all_have_triggering_assumptions(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.triggeringAssumptions

    def test_all_have_symptoms(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.symptoms

    def test_all_have_impact_class(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.impactClass

    def test_all_have_recovery_path(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.recoveryPath.description

    def test_all_have_recommended_tests(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.recommendedTests

    def test_all_have_mitigation(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.mitigationNote

    def test_all_have_monitoring_hooks(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.operationalBurden.monitoringHooks


# ── Impact class separation ──────────────────────────────────────────


class TestImpactClassSeparation:
    def test_multiple_impact_classes(self, full_input):
        report = analyze_assumption_liveness(full_input)
        classes = {s.impactClass for s in report.scenarios}
        assert len(classes) >= 2

    def test_liveness_vs_operational(self, full_input):
        report = analyze_assumption_liveness(full_input)
        classes = {s.impactClass for s in report.scenarios}
        assert "liveness-failure" in classes
        assert "operational-friction" in classes

    def test_exploitability_separate(self, stale_price_input):
        report = analyze_assumption_liveness(stale_price_input)
        sc = [s for s in report.scenarios if s.id == "stale-price-feed"]
        assert sc[0].impactClass == "exploitability"


# ── Risk scoring ─────────────────────────────────────────────────────


class TestRiskScoring:
    def test_no_scenarios_low(self):
        # A ledger that was analysed and tripped nothing is genuinely "low".
        # (An *empty* ledger is not — see test_empty_ledger_is_not_low, #2493.)
        s = compute_risk_summary([], [AssumptionLedgerRow(statement="X")])
        assert "low" in s

    def test_critical_scenario(self):
        s = compute_risk_summary(
            [LivenessScenario(severity="critical")], [])
        assert "critical" in s

    def test_high_scenario(self):
        s = compute_risk_summary(
            [LivenessScenario(severity="high")], [])
        assert "high" in s

    def test_contradicted_noted(self):
        s = compute_risk_summary(
            [LivenessScenario(severity="medium")],
            [AssumptionLedgerRow(status="contradicted")],
        )
        assert "contradicted" in s

    def test_privileged_only_noted(self):
        s = compute_risk_summary(
            [LivenessScenario(
                severity="high",
                recoveryPath=RecoveryPath(permissionless=False),
            )],
            [],
        )
        assert "privileged" in s


# ── Assumption status mechanism ──────────────────────────────────────


class TestAssumptionStatus:
    def test_default_unverified(self):
        inp = AssumptionLivenessInput(manualAssumptions=["Some assumption"])
        report = analyze_assumption_liveness(inp)
        assert report.ledger[0].status == "unverified"

    def test_verified_via_annotation(self):
        inp = AssumptionLivenessInput(
            manualAssumptions=["Some assumption"],
            annotations={"A-001:status": "verified"},
        )
        report = analyze_assumption_liveness(inp)
        assert report.ledger[0].status == "verified"

    def test_contradicted_via_annotation(self):
        inp = AssumptionLivenessInput(
            manualAssumptions=["Some assumption"],
            annotations={"A-001:status": "contradicted"},
        )
        report = analyze_assumption_liveness(inp)
        assert report.ledger[0].status == "contradicted"

    def test_status_by_statement_key(self):
        inp = AssumptionLivenessInput(
            manualAssumptions=["Unique statement"],
            annotations={"Unique statement:status": "verified"},
        )
        report = analyze_assumption_liveness(inp)
        assert report.ledger[0].status == "verified"


# ── Validation ───────────────────────────────────────────────────────


class TestValidation:
    def test_empty_input_error(self):
        inp = AssumptionLivenessInput()
        errs = _validate_input(inp)
        assert any("No assumptions" in e for e in errs)

    def test_duplicate_assumption_error(self):
        inp = AssumptionLivenessInput(
            manualAssumptions=["Same thing", "Same thing"],
        )
        errs = _validate_input(inp)
        assert any("Duplicate" in e for e in errs)

    def test_valid_input_no_errors(self, verified_input):
        errs = _validate_input(verified_input)
        assert errs == []


# ── Prior-phase import ───────────────────────────────────────────────


class TestPriorPhaseImport:
    def test_import_assumptions_list(self, tmp_path):
        art = tmp_path / "phase1.json"
        art.write_text(json.dumps({"assumptions": ["A1", "A2"]}))
        result = import_assumptions_from_artifacts([str(art)])
        assert result == ["A1", "A2"]

    def test_import_environment_notes(self, tmp_path):
        art = tmp_path / "phase1.json"
        art.write_text(json.dumps({"environmentNotes": ["E1"]}))
        result = import_assumptions_from_artifacts([str(art)])
        assert result == ["E1"]

    def test_import_string_value(self, tmp_path):
        art = tmp_path / "phase1.json"
        art.write_text(json.dumps({"assumption": "single"}))
        result = import_assumptions_from_artifacts([str(art)])
        assert result == ["single"]

    def test_missing_file_skipped(self, tmp_path):
        result = import_assumptions_from_artifacts([str(tmp_path / "nope.json")])
        assert result == []

    def test_invalid_json_skipped(self, tmp_path):
        art = tmp_path / "bad.json"
        art.write_text("not json{{{")
        result = import_assumptions_from_artifacts([str(art)])
        assert result == []

    def test_non_object_json_skipped(self, tmp_path):
        # #1001: a valid JSON whose top level is a list/number/string must be
        # skipped, not crash the graceful-degradation path with AttributeError.
        arr = tmp_path / "arr.json"
        arr.write_text(json.dumps(["A1", "A2"]))
        num = tmp_path / "num.json"
        num.write_text("42")
        good = tmp_path / "good.json"
        good.write_text(json.dumps({"assumptions": ["OK"]}))
        result = import_assumptions_from_artifacts([str(arr), str(num), str(good)])
        assert result == ["OK"]

    def test_integration_with_analyze(self, tmp_path):
        """Prior artifacts are imported into the analysis."""
        art = tmp_path / "prior.json"
        art.write_text(json.dumps({
            "assumptions": ["Executor relayer is always online"],
        }))
        inp = AssumptionLivenessInput(
            priorPhaseArtifacts=[str(art)],
        )
        report = analyze_assumption_liveness(inp)
        statements = [r.statement for r in report.ledger]
        assert "Executor relayer is always online" in statements


# ── Markdown rendering ───────────────────────────────────────────────


class TestMarkdownRendering:
    def test_header(self, verified_input):
        report = analyze_assumption_liveness(verified_input)
        md = _render_markdown(report)
        assert "# Assumption Liveness Analysis" in md

    def test_ledger_table(self, verified_input):
        report = analyze_assumption_liveness(verified_input)
        md = _render_markdown(report)
        assert "## Assumption Ledger" in md
        assert "A-001" in md

    def test_scenario_matrix(self, full_input):
        report = analyze_assumption_liveness(full_input)
        md = _render_markdown(report)
        assert "## Weird-Condition Scenario Matrix" in md

    def test_highest_friction(self, full_input):
        report = analyze_assumption_liveness(full_input)
        md = _render_markdown(report)
        assert "## Highest-Friction Recoveries" in md

    def test_permission_map(self, full_input):
        report = analyze_assumption_liveness(full_input)
        md = _render_markdown(report)
        assert "## Permissionless vs Privileged Recovery Map" in md

    def test_pain_points(self, full_input):
        report = analyze_assumption_liveness(full_input)
        md = _render_markdown(report)
        assert "## Likely Operational Pain Points" in md

    def test_risk_summary_in_md(self, verified_input):
        report = analyze_assumption_liveness(verified_input)
        md = _render_markdown(report)
        assert "**Risk summary:**" in md

    def test_no_scenarios_message(self):
        report = AssumptionLivenessReport()
        md = _render_markdown(report)
        assert "No weird-condition scenarios detected" in md

    def test_validation_errors_shown(self):
        report = AssumptionLivenessReport(validationErrors=["bad input"])
        md = _render_markdown(report)
        assert "## Validation Errors" in md
        assert "bad input" in md


# ── Output artefacts ─────────────────────────────────────────────────


class TestOutputArtefacts:
    def test_saves_json(self, tmp_path, verified_input):
        analyze_assumption_liveness(verified_input, output_dir=tmp_path)
        assert (tmp_path / "assumption-liveness.json").exists()

    def test_saves_md(self, tmp_path, verified_input):
        analyze_assumption_liveness(verified_input, output_dir=tmp_path)
        assert (tmp_path / "assumption-liveness.md").exists()

    def test_json_parseable(self, tmp_path, verified_input):
        analyze_assumption_liveness(verified_input, output_dir=tmp_path)
        data = json.loads((tmp_path / "assumption-liveness.json").read_text())
        assert "ledger" in data
        assert "scenarios" in data

    def test_report_json_serialisable(self, full_input):
        report = analyze_assumption_liveness(full_input)
        s = json.dumps(report.to_dict())
        assert '"ledger"' in s
        assert '"scenarios"' in s


# ── Empty / partial inputs ───────────────────────────────────────────


class TestPartialInputs:
    def test_empty_input_no_crash(self):
        report = analyze_assumption_liveness(AssumptionLivenessInput())
        assert report.riskSummary

    def test_single_assumption(self):
        inp = AssumptionLivenessInput(
            manualAssumptions=["Oracle is always fresh"],
        )
        report = analyze_assumption_liveness(inp)
        assert len(report.ledger) == 1

    def test_fee_only(self):
        inp = AssumptionLivenessInput(
            feeAssumptions=["Gas estimation is accurate"],
        )
        report = analyze_assumption_liveness(inp)
        assert len(report.ledger) == 1


# ── Full-featured analysis ───────────────────────────────────────────


class TestFullFeatured:
    def test_many_scenarios(self, full_input):
        report = analyze_assumption_liveness(full_input)
        assert len(report.scenarios) >= 6

    def test_many_ledger_rows(self, full_input):
        report = analyze_assumption_liveness(full_input)
        assert len(report.ledger) == 12

    def test_permissionless_and_privileged(self, full_input):
        report = analyze_assumption_liveness(full_input)
        perm = [s for s in report.scenarios if s.recoveryPath.permissionless]
        priv = [s for s in report.scenarios if not s.recoveryPath.permissionless]
        assert perm
        assert priv

    def test_multiple_categories(self, full_input):
        report = analyze_assumption_liveness(full_input)
        cats = {s.category for s in report.scenarios}
        assert len(cats) >= 4

    def test_all_scenarios_have_category(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.category

    def test_all_recovery_paths_have_steps(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            assert sc.recoveryPath.steps

    def test_operator_burden_present(self, full_input):
        report = analyze_assumption_liveness(full_input)
        for sc in report.scenarios:
            ob = sc.operationalBurden
            assert ob.operatorActions or ob.userActions


# ── #1834: greedy-substring mislabelling ─────────────────────────────


class TestGreedySubstringFix:
    # -- Medium: "dead" ⊂ "deadline", "locked" ⊂ "unlocked" --
    def test_deadline_not_liveness(self):
        # #1834: bare "dead" must not match "deadline".
        assert (_classify_impact("Admin can extend the claim deadline")
                != "liveness-failure")

    def test_unlocked_not_liveness(self):
        # #1834: bare "locked" must not match "unlocked".
        assert (_classify_impact("Funds are unlocked at maturity")
                != "liveness-failure")

    def test_dead_word_still_liveness(self):
        # A genuine standalone "dead" is still liveness-failure.
        assert (_classify_impact("The keeper is dead and never returns")
                == "liveness-failure")

    def test_locked_word_still_liveness(self):
        assert (_classify_impact("User funds are locked indefinitely")
                == "liveness-failure")

    def test_benign_deadline_no_expensive_recovery(self):
        # #1834 headline: an admin/deadline assumption must not spuriously emit
        # the High `expensive-recovery-path` scenario. Pre-fix, "dead" ⊂
        # "deadline" made it liveness-failure which (with "admin" →
        # privileged-recovery) satisfied _gen_expensive_recovery's trigger.
        inp = AssumptionLivenessInput(
            timingAssumptions=["Admin can extend the claim deadline"],
        )
        report = analyze_assumption_liveness(inp)
        ids = {s.id for s in report.scenarios}
        assert "expensive-recovery-path" not in ids

    # -- Low: detectability "log" ⊂ logic/backlog, "event" ⊂ prevent --
    def test_backlog_not_observable(self):
        assert (_classify_detectability("Protocol maintains a backlog of jobs")
                != "observable")

    def test_logic_not_observable(self):
        assert (_classify_detectability("A logic error goes unnoticed")
                != "observable")

    def test_prevent_not_observable(self):
        assert (_classify_detectability("Guards prevent duplicate submissions")
                != "observable")

    def test_genuine_log_event_observable(self):
        # Standalone "log" and "event" (no "emit"/"monitor") still register.
        assert (_classify_detectability("The system writes a log for each event")
                == "observable")

    # -- Low: dependency "chain" ⊂ chainlink, "ttl" ⊂ settlement --
    def test_chainlink_is_external_actor(self):
        # "chain" must not route a Chainlink oracle to "environment".
        assert (_classify_dependency("Chainlink oracle provides price data")
                == "external-actor")

    def test_chain_word_still_environment(self):
        assert (_classify_dependency("A chain reorg reverts recent state")
                == "environment")

    def test_settlement_not_timing_via_ttl(self):
        # "ttl" must not match inside "settlement".
        assert (_classify_dependency("Settlement batch is finalized")
                != "timing")

    def test_ttl_word_still_timing(self):
        assert _classify_dependency("Message TTL is 60 seconds") == "timing"

    # -- Low: unreachable receiver fallback removed (behavior preserved) --
    def test_external_actor_without_receiver_no_scenario(self):
        # receiver-never-clears must not fire for an external-actor row that
        # never mentions receiver/clear/inbound/pending/queue/backlog — the
        # removed fallback (which also required "receiver") added nothing.
        inp = AssumptionLivenessInput(
            externalActorAssumptions=["Sequencer orders transactions fairly"],
        )
        report = analyze_assumption_liveness(inp)
        ids = {s.id for s in report.scenarios}
        assert "receiver-never-clears" not in ids


# ── Expensive recovery scenario ──────────────────────────────────────


class TestExpensiveRecovery:
    def test_expensive_detected(self):
        """Privileged recovery on liveness-critical assumption."""
        inp = AssumptionLivenessInput(
            externalActorAssumptions=[
                "Admin must manually restart the protocol if halted",
            ],
        )
        report = analyze_assumption_liveness(inp)
        ids = {s.id for s in report.scenarios}
        assert "expensive-recovery-path" in ids

    def test_expensive_privileged(self):
        inp = AssumptionLivenessInput(
            externalActorAssumptions=[
                "Admin must manually restart the protocol if halted",
            ],
        )
        report = analyze_assumption_liveness(inp)
        sc = [s for s in report.scenarios if s.id == "expensive-recovery-path"]
        assert sc[0].recoveryPath.permissionless is False


def test_classify_impact_deadlock_compounds_are_liveness_failures():
    """Regression (#1834 re-review): the \bdead\b anchoring dropped the compound
    liveness terms the pre-fix substring caught; deadlock/deadman must classify as
    liveness-failure, while 'deadline' must NOT."""
    from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
        _classify_impact,
    )
    assert _classify_impact("The contract is deadlocked") == "liveness-failure"
    assert _classify_impact("a deadman switch guards it") == "liveness-failure"
    assert _classify_impact("swap must run before the deadline") != "liveness-failure"


def test_impact_theft_beats_privileged_actor_words() -> None:
    # "governance can drain the treasury" is exploitability, not operational-
    # friction — the common privileged-actor words must not shadow theft verbs.
    from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
        _classify_impact,
    )
    assert _classify_impact(
        "Governance can bypass the timelock and drain the treasury"
    ) == "exploitability"
    # a purely operational statement still classifies operational-friction
    assert _classify_impact(
        "Requires manual operator intervention"
    ) == "operational-friction"


# ── #2493 / #2520: prior-phase artefact import ───────────────────────


def _threat_model_json():
    """A threat-model.json as this very phase writes it (models.ThreatModel)."""
    return {
        "protocol": "vault",
        "trustBoundaries": [
            {
                "name": "user → vault",
                "crossingData": "deposit amount",
                "assumptions": ["Caller supplies a fresh price"],
                "riskLevel": "high",
            },
        ],
        "environmentAssumptions": [
            {
                "assumption": "Keeper bot pokes the vault every hour",
                "enforcedInCode": False,
                "enforcementLocation": "",
                "breakageConsequence": "positions go unliquidated",
            },
            {
                "assumption": "Sequencer stays live",
                "enforcedInCode": False,
                "enforcementLocation": "",
                "breakageConsequence": "no one can exit",
            },
        ],
    }


class TestThreatModelImport:
    def test_environment_assumptions_key_imported(self, tmp_path):
        # The importer's key tuple omitted `environmentAssumptions` — the actual
        # top-level key of threat-model.json, this phase's own artefact — so
        # pointing the tool at the threat model imported nothing. (#2493)
        art = tmp_path / "threat-model.json"
        art.write_text(json.dumps(_threat_model_json()))
        result = import_assumptions_from_artifacts([str(art)])
        assert "Keeper bot pokes the vault every hour" in result
        assert "Sequencer stays live" in result

    def test_nested_trust_boundary_assumptions_imported(self, tmp_path):
        # trustBoundaries[].assumptions is the other place a threat model keeps
        # assumptions; a top-level-only scan never saw them. (#2493)
        art = tmp_path / "threat-model.json"
        art.write_text(json.dumps(_threat_model_json()))
        result = import_assumptions_from_artifacts([str(art)])
        assert "Caller supplies a fresh price" in result

    def test_threat_model_produces_a_ledger(self, tmp_path):
        # End-to-end of #2493: the run used to write an empty ledger, no
        # validation error, and a "low — no weird-condition scenarios" summary
        # for a protocol whose assumptions were never analysed.
        art = tmp_path / "threat-model.json"
        art.write_text(json.dumps(_threat_model_json()))
        inp = AssumptionLivenessInput(priorPhaseArtifacts=[str(art)])
        report = analyze_assumption_liveness(inp)
        statements = [r.statement for r in report.ledger]
        assert "Keeper bot pokes the vault every hour" in statements
        assert len(report.ledger) == 3

    def test_empty_import_is_not_a_clean_bill_of_health(self, tmp_path):
        # Naming prior-phase artefacts used to suppress the "No assumptions"
        # error outright, so an import that yielded nothing wrote an all-clear
        # artifact to disk with no complaint at all. Empty ≠ clean. (#2493)
        art = tmp_path / "unrelated.json"
        art.write_text(json.dumps({"somethingElse": [1, 2, 3]}))
        inp = AssumptionLivenessInput(priorPhaseArtifacts=[str(art)])
        report = analyze_assumption_liveness(inp)
        assert report.ledger == []
        assert any("No assumptions" in e for e in report.validationErrors)
        assert not report.riskSummary.startswith("low")

    def test_empty_ledger_is_not_low(self):
        # compute_risk_summary reported "low" for a ledger that was never
        # populated, which is the artifact-level face of the same bug. (#2493)
        assert not compute_risk_summary([], []).startswith("low")


class TestObjectValuedAssumptions:
    def test_statement_is_the_assumption_not_a_dict_repr(self, tmp_path):
        # Object-valued assumption entries (oapp-integration-misuse.json's
        # ProtocolAssumption) were run through str(), so the ledger's statement
        # became a Python dict repr rendered verbatim into the .md table. (#2520)
        art = tmp_path / "oapp-integration-misuse.json"
        art.write_text(json.dumps({"assumptions": [{
            "id": "PA-001",
            "assumption": "lzReceive is only callable by the endpoint",
            "surface": "lzReceive",
            "violationImpact": "spoofed messages",
            "checkType": "access-control",
            "invariant": "msg.sender == endpoint",
            "notes": "",
        }]}))
        result = import_assumptions_from_artifacts([str(art)])
        assert result == ["lzReceive is only callable by the endpoint"]

    def test_classifiers_ignore_violation_impact(self, tmp_path):
        # impactClass was chosen by the keyword "spoof" sitting inside
        # *violationImpact*, not by the assumption itself. (#2520)
        art = tmp_path / "oapp-integration-misuse.json"
        art.write_text(json.dumps({"assumptions": [{
            "id": "PA-001",
            "assumption": "lzReceive is only callable by the endpoint",
            "violationImpact": "spoofed messages",
        }]}))
        inp = AssumptionLivenessInput(priorPhaseArtifacts=[str(art)])
        report = analyze_assumption_liveness(inp)
        assert report.ledger[0].impactClass != "exploitability"

    def test_violation_impact_carried_in_notes(self, tmp_path):
        # The consequence-of-violation is preserved, just out of the statement.
        # (#2520)
        art = tmp_path / "oapp-integration-misuse.json"
        art.write_text(json.dumps({"assumptions": [{
            "assumption": "lzReceive is only callable by the endpoint",
            "violationImpact": "spoofed messages",
        }]}))
        inp = AssumptionLivenessInput(priorPhaseArtifacts=[str(art)])
        report = analyze_assumption_liveness(inp)
        assert "spoofed messages" in report.ledger[0].notes

    def test_no_dict_repr_in_markdown(self, tmp_path):
        # The repr leaked verbatim into the assumption-liveness.md ledger table.
        # (#2520)
        art = tmp_path / "oapp-integration-misuse.json"
        art.write_text(json.dumps({"assumptions": [{
            "id": "PA-001",
            "assumption": "lzReceive is only callable by the endpoint",
            "violationImpact": "spoofed messages",
        }]}))
        inp = AssumptionLivenessInput(priorPhaseArtifacts=[str(art)])
        md = _render_markdown(analyze_assumption_liveness(inp))
        assert "'id':" not in md
        assert "lzReceive is only callable by the endpoint" in md

    def test_records_expose_statement_and_impact(self, tmp_path):
        art = tmp_path / "a.json"
        art.write_text(json.dumps({"environmentAssumptions": [
            {"assumption": "Sequencer stays live",
             "breakageConsequence": "no one can exit"},
        ]}))
        recs = import_assumption_records_from_artifacts([str(art)])
        assert recs == [{"statement": "Sequencer stays live",
                         "violationImpact": "no one can exit"}]

    def test_object_without_statement_is_withheld(self, tmp_path):
        # An object with no recognisable assumption text yields nothing rather
        # than a repr row — a false ledger entry costs the auditor real time.
        # (#2520)
        art = tmp_path / "a.json"
        art.write_text(json.dumps({"assumptions": [{"enforcedInCode": False}]}))
        assert import_assumptions_from_artifacts([str(art)]) == []


# ── #2521 / #2522: over-matching liveness keywords ───────────────────


class TestLivenessKeywordOverMatch:
    def test_bare_verb_lock_not_liveness(self):
        # `\block(ed|s)?\b` made the (ed|s) group optional, so the benign verb
        # "lock"/"locks" matched and vote-escrow staking read as a liveness
        # failure. (#2521)
        assert (_classify_impact("Users lock tokens for 4 years")
                != "liveness-failure")
        assert (_classify_impact("The vault locks deposits per epoch")
                != "liveness-failure")

    def test_locked_participle_still_liveness(self):
        assert (_classify_impact("User funds are locked indefinitely")
                == "liveness-failure")

    def test_vote_escrow_no_expensive_recovery(self):
        # Headline of #2521: "lock" + "owner" made the row liveness-failure +
        # privileged-recovery, emitting a High expensive-recovery-path scenario
        # for a plain vote-escrow staking assumption.
        inp = AssumptionLivenessInput(
            manualAssumptions=[
                "Users lock tokens for 4 years; the owner sets the multiplier",
            ],
        )
        report = analyze_assumption_liveness(inp)
        ids = {s.id for s in report.scenarios}
        assert "expensive-recovery-path" not in ids

    def test_plural_block_production_not_liveness(self):
        # "blocks" was a plain substring, so the plural chain-block noun
        # re-introduced exactly the mislabel #982 removed for bare "block" —
        # the guard test only ever covered the singular phrasing. (#2522)
        assert (_classify_impact("Blocks are produced every 12 seconds")
                != "liveness-failure")

    def test_blocks_verb_sense_still_liveness(self):
        # The verb sense the keyword was there for still classifies. (#2522)
        assert (_classify_impact("The guard blocks all withdrawals")
                == "liveness-failure")
        assert (_classify_impact("A paused module blocks the users")
                == "liveness-failure")

    def test_block_time_assumption_no_expensive_recovery(self):
        # Escalation of #2522: a normal block-time assumption naming an admin
        # produced a High expensive-recovery-path scenario.
        inp = AssumptionLivenessInput(
            environmentAssumptions=[
                "The sequencer admin ensures blocks are produced every 2 seconds",
            ],
        )
        report = analyze_assumption_liveness(inp)
        ids = {s.id for s in report.scenarios}
        assert "expensive-recovery-path" not in ids


# ── #2523: import mutation and the duplicate check ───────────────────


class TestImportPurity:
    def test_analyze_does_not_mutate_input(self, tmp_path):
        # The import wrote back onto inp.environmentAssumptions, so a second
        # call on the same (plain mutable dataclass) input kept growing the
        # ledger. (#2523)
        art = tmp_path / "prior.json"
        art.write_text(json.dumps({"assumptions": ["Oracle price feed is fresh"]}))
        inp = AssumptionLivenessInput(priorPhaseArtifacts=[str(art)])
        first = analyze_assumption_liveness(inp)
        second = analyze_assumption_liveness(inp)
        assert inp.environmentAssumptions == []
        assert ([r.statement for r in first.ledger]
                == [r.statement for r in second.ledger])

    def test_imported_duplicates_reported_and_collapsed(self, tmp_path):
        # Validation ran before the import, so an imported statement that
        # duplicated a manual one produced three identical ledger rows and an
        # empty validationErrors. (#2523)
        a = tmp_path / "a.json"
        a.write_text(json.dumps({"assumptions": ["Oracle price feed is always fresh"]}))
        b = tmp_path / "b.json"
        b.write_text(json.dumps({"assumptions": ["Oracle price feed is always fresh"]}))
        inp = AssumptionLivenessInput(
            manualAssumptions=["Oracle price feed is always fresh"],
            priorPhaseArtifacts=[str(a), str(b)],
        )
        report = analyze_assumption_liveness(inp)
        assert len(report.ledger) == 1
        assert any("Duplicate" in e for e in report.validationErrors)

    def test_distinct_imports_still_merged(self, tmp_path):
        art = tmp_path / "prior.json"
        art.write_text(json.dumps(
            {"assumptions": ["Relayer is online", "Fees are paid"]}))
        inp = AssumptionLivenessInput(
            manualAssumptions=["Oracle is fresh"],
            priorPhaseArtifacts=[str(art)],
        )
        report = analyze_assumption_liveness(inp)
        assert len(report.ledger) == 3
        assert report.validationErrors == []


# ── #2548: unreachable guard after the timing fallback ───────────────


def test_no_traffic_fallback_guard_is_not_dead_code():
    # The second `if not triggered: return []` after the timing/environment
    # fallback could never fire — the fallback selects a strict superset of the
    # timing rows `_has_timing` just asserted — so it read as a real
    # degradation path that an auditor could waste time reasoning about. (#2548)
    import inspect
    code = [ln for ln in inspect.getsource(_gen_no_traffic).splitlines()
            if not ln.strip().startswith("#")]
    assert "\n".join(code).count("return []") == 1


def test_no_traffic_always_fires_for_a_timing_ledger():
    # The invariant that makes the removed guard dead: any ledger with a timing
    # row yields the scenario. (#2548)
    for stmt in ("Message expiry is 7 days", "Deadline of 24 hours for claim",
                 "Message TTL is 60 seconds"):
        inp = AssumptionLivenessInput(timingAssumptions=[stmt])
        ledger = build_ledger(inp)
        assert any(r.dependencyType == "timing" for r in ledger)
        assert _gen_no_traffic(ledger, inp)
