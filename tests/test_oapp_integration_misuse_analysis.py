"""Tests for Phase 2.8 — OApp Integration Misuse Analysis."""
from __future__ import annotations

import json

import pytest

from audit_core.models import (
    HostileOAppProfile,
    IntegrationSurface,
    MisuseScenario,
    OAppIntegrationInput,
    OAppIntegrationReport,
    ProtocolAssumption,
)
from audit_core.phases.p2_threat_modeling.oapp_integration_misuse_analysis import (
    _SCENARIO_GENERATORS,
    PHASE,
    _extract_assumptions,
    _generate_hostile_profiles,
    _render_markdown,
    _validate_input,
    _value_conservation_invariants,
    analyze_oapp_integration_misuse,
    compute_risk_summary,
    get_hook_registry,
    list_hook_registries,
    register_hook_registry,
)

# ── Fixtures ─────────────────────────────────────────────────────────


@pytest.fixture()
def simple_receive_input():
    """Minimal OApp with just a receive hook."""
    return OAppIntegrationInput(
        surfaces=[
            IntegrationSurface(
                name="lzReceive",
                hookType="receive",
                module="Endpoint",
                callerRestriction="Endpoint only",
                canRevert=True,
                mutatesState=True,
            ),
        ],
        protocol="layerzero",
    )


@pytest.fixture()
def compose_input():
    """Protocol with compose hook enabled."""
    return OAppIntegrationInput(
        surfaces=[
            IntegrationSurface(
                name="lzReceive", hookType="receive", module="Endpoint",
                canRevert=True, mutatesState=True,
            ),
        ],
        protocol="layerzero",
        hasComposeHook=True,
    )


@pytest.fixture()
def decimal_input():
    """OApp with decimal conversion (OFT-like)."""
    return OAppIntegrationInput(
        surfaces=[
            IntegrationSurface(
                name="lzReceive", hookType="receive", module="Endpoint",
                canRevert=True, mutatesState=True,
            ),
        ],
        protocol="layerzero",
        hasDecimalConversion=True,
    )


@pytest.fixture()
def ordered_nonce_input():
    """OApp that relies on ordered nonce delivery."""
    return OAppIntegrationInput(
        surfaces=[
            IntegrationSurface(
                name="lzReceive", hookType="receive", module="Endpoint",
                canRevert=True, mutatesState=True,
            ),
        ],
        protocol="layerzero",
        hasOrderedNonce=True,
    )


@pytest.fixture()
def safe_revert_input():
    """OApp where revert in receive is safely handled by protocol design."""
    return OAppIntegrationInput(
        surfaces=[
            IntegrationSurface(
                name="lzReceive", hookType="receive", module="Endpoint",
                canRevert=True, mutatesState=True,
            ),
        ],
        protocol="layerzero",
        annotations={"lzReceive:revert-safe": "handled"},
    )


@pytest.fixture()
def full_featured_input():
    """OApp with all features enabled."""
    return OAppIntegrationInput(
        protocol="layerzero",
        hasComposeHook=True,
        hasMessageInspector=True,
        hasOrderedNonce=True,
        hasTrustedPeerMapping=True,
        hasDelegateConfig=True,
        hasRefundHandling=True,
        hasDecimalConversion=True,
        hasRetryMechanism=True,
    )


@pytest.fixture()
def hostile_reverting_oapp():
    """Pre-built hostile profile for testing."""
    return HostileOAppProfile(
        id="hostile-receiver-revert",
        name="RevertingReceiver",
        description="OApp that always reverts in receive hook",
        behaviour="revert('hostile') in receive callback",
        targetHooks=["lzReceive"],
    )


# ── Model defaults ──────────────────────────────────────────────────


class TestModels:
    def test_integration_surface_defaults(self):
        s = IntegrationSurface()
        assert s.name == ""
        assert s.canRevert is True
        assert s.mutatesState is False

    def test_misuse_scenario_defaults(self):
        s = MisuseScenario()
        assert s.severity == "medium"
        assert s.preconditions == []
        assert s.faultClass == ""

    def test_hostile_profile_defaults(self):
        h = HostileOAppProfile()
        assert h.targetHooks == []

    def test_protocol_assumption_defaults(self):
        a = ProtocolAssumption()
        assert a.checkType == ""
        assert a.invariant == ""

    def test_input_defaults(self):
        i = OAppIntegrationInput()
        assert i.surfaces == []
        assert i.hasComposeHook is False
        assert i.annotations == {}

    def test_report_to_dict(self):
        r = OAppIntegrationReport()
        d = r.to_dict()
        assert isinstance(d, dict)
        assert "scenarios" in d
        assert "hostileProfiles" in d

    def test_report_json_roundtrip(self):
        r = OAppIntegrationReport(riskSummary="test")
        s = json.dumps(r.to_dict())
        d = json.loads(s)
        assert d["riskSummary"] == "test"


# ── Phase constant ───────────────────────────────────────────────────


class TestPhase:
    def test_phase_value(self):
        assert PHASE == "2.8"


# ── Hook registry ────────────────────────────────────────────────────


class TestHookRegistry:
    def test_builtin_registries(self):
        regs = list_hook_registries()
        assert "layerzero" in regs
        assert "generic" in regs

    def test_layerzero_hooks(self):
        factory = get_hook_registry("layerzero")
        assert factory is not None
        hooks = factory("layerzero")
        names = {h.name for h in hooks}
        assert "lzReceive" in names
        assert "lzCompose" in names
        assert "setPeer" in names

    def test_generic_hooks(self):
        factory = get_hook_registry("generic")
        hooks = factory("generic")
        assert len(hooks) >= 1
        assert hooks[0].hookType == "receive"

    def test_unknown_registry_none(self):
        assert get_hook_registry("nonexistent") is None

    def test_register_custom(self):
        def my_factory(proto: str) -> list[IntegrationSurface]:
            return [IntegrationSurface(name="myHook", hookType="custom")]
        register_hook_registry("test-proto", my_factory)
        assert "test-proto" in list_hook_registries()
        hooks = get_hook_registry("test-proto")("test-proto")
        assert hooks[0].name == "myHook"


# ── Simple receive hook ──────────────────────────────────────────────


class TestSimpleReceive:
    def test_produces_scenarios(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        assert len(report.scenarios) >= 1

    def test_receiver_revert_detected(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        ids = {s.id for s in report.scenarios}
        assert any("receiver-revert" in i for i in ids)

    def test_partial_mutation_detected(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        ids = {s.id for s in report.scenarios}
        assert "receiver-partial-mutation" in ids

    def test_surfaces_populated(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        assert len(report.surfaces) >= 1

    def test_assumptions_extracted(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        assert len(report.assumptions) >= 1

    def test_hostile_profiles_generated(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        assert len(report.hostileProfiles) >= 1

    def test_risk_summary(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        assert report.riskSummary


# ── Compose hook protocol ────────────────────────────────────────────


class TestComposeHook:
    def test_compose_misbehave_detected(self, compose_input):
        report = analyze_oapp_integration_misuse(compose_input)
        ids = {s.id for s in report.scenarios}
        assert "compose-misbehave" in ids

    def test_compose_hostile_profile(self, compose_input):
        report = analyze_oapp_integration_misuse(compose_input)
        profile_ids = {p.id for p in report.hostileProfiles}
        assert "hostile-compose-failure" in profile_ids

    def test_compose_scenario_severity(self, compose_input):
        report = analyze_oapp_integration_misuse(compose_input)
        compose_sc = [s for s in report.scenarios if s.id == "compose-misbehave"]
        assert compose_sc[0].severity in ("high", "critical")


# ── Decimal normalisation ────────────────────────────────────────────


class TestDecimalNormalisation:
    def test_decimal_conversion_loss_detected(self, decimal_input):
        report = analyze_oapp_integration_misuse(decimal_input)
        ids = {s.id for s in report.scenarios}
        assert "decimal-conversion-loss" in ids

    def test_value_conservation_invariants(self, decimal_input):
        report = analyze_oapp_integration_misuse(decimal_input)
        assumption_ids = {a.id for a in report.assumptions}
        assert "value-conservation-send-receive" in assumption_ids
        assert "value-conservation-dust-recovery" in assumption_ids

    def test_decimal_scenario_has_harness(self, decimal_input):
        report = analyze_oapp_integration_misuse(decimal_input)
        dec_sc = [s for s in report.scenarios if s.id == "decimal-conversion-loss"]
        assert dec_sc[0].recommendedHarness

    def test_hostile_profile_for_precision(self, decimal_input):
        report = analyze_oapp_integration_misuse(decimal_input)
        profile_ids = {p.id for p in report.hostileProfiles}
        assert "hostile-decimal-conversion" in profile_ids


# ── Ordered nonce flag misuse ────────────────────────────────────────


class TestOrderedNonce:
    def test_ordering_misuse_detected(self, ordered_nonce_input):
        report = analyze_oapp_integration_misuse(ordered_nonce_input)
        ids = {s.id for s in report.scenarios}
        assert "ordering-assumption-misuse" in ids

    def test_ordering_severity_high(self, ordered_nonce_input):
        report = analyze_oapp_integration_misuse(ordered_nonce_input)
        sc = [s for s in report.scenarios if s.id == "ordering-assumption-misuse"]
        assert sc[0].severity in ("high", "critical")

    def test_ordering_fault_class(self, ordered_nonce_input):
        report = analyze_oapp_integration_misuse(ordered_nonce_input)
        sc = [s for s in report.scenarios if s.id == "ordering-assumption-misuse"]
        assert sc[0].faultClass == "dangerous-integration-assumption"


# ── False-positive control: safe revert ──────────────────────────────


class TestFalsePositiveControl:
    def test_no_receiver_revert_when_safe(self, safe_revert_input):
        """Annotated revert-safe → no receiver-revert scenario."""
        report = analyze_oapp_integration_misuse(safe_revert_input)
        ids = {s.id for s in report.scenarios}
        assert not any("receiver-revert-lzReceive" == i for i in ids)

    def test_partial_mutation_still_fires(self, safe_revert_input):
        """Revert-safe annotation only silences revert, not partial mutation."""
        report = analyze_oapp_integration_misuse(safe_revert_input)
        ids = {s.id for s in report.scenarios}
        assert "receiver-partial-mutation" in ids


# ── Full featured OApp ───────────────────────────────────────────────


class TestFullFeatured:
    def test_many_scenarios(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        assert len(report.scenarios) >= 8

    def test_all_fault_classes_present(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        classes = {s.faultClass for s in report.scenarios}
        assert "dangerous-integration-assumption" in classes
        assert "application-bug" in classes

    def test_all_scenarios_have_harness(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        for sc in report.scenarios:
            assert sc.recommendedHarness

    def test_all_scenarios_have_hook(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        for sc in report.scenarios:
            assert sc.targetHook

    def test_all_scenarios_have_mitigation(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        for sc in report.scenarios:
            assert sc.mitigationNote

    def test_risk_critical_or_high(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        assert "critical" in report.riskSummary or "high" in report.riskSummary


# ── Scenario properties ─────────────────────────────────────────────


class TestScenarioProperties:
    def test_all_have_violated_assumption(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        for sc in report.scenarios:
            assert sc.violatedAssumption

    def test_all_have_protocol_consequence(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        for sc in report.scenarios:
            assert sc.protocolConsequence

    def test_all_have_oapp_consequence(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        for sc in report.scenarios:
            assert sc.oappConsequence


# ── Risk scoring ─────────────────────────────────────────────────────


class TestRiskScoring:
    def test_no_scenarios_low(self):
        assert "low" in compute_risk_summary([])

    def test_critical_scenario(self):
        s = compute_risk_summary([MisuseScenario(severity="critical")])
        assert "critical" in s

    def test_high_scenario(self):
        s = compute_risk_summary([MisuseScenario(severity="high")])
        assert "high" in s

    def test_medium_only(self):
        s = compute_risk_summary([MisuseScenario(severity="medium")])
        assert "medium" in s

    def test_critical_trumps_high(self):
        s = compute_risk_summary([
            MisuseScenario(severity="high"),
            MisuseScenario(severity="critical"),
        ])
        assert "critical" in s


# ── Assumption extraction ────────────────────────────────────────────


class TestAssumptions:
    def test_assumptions_from_scenarios(self):
        scenarios = [
            MisuseScenario(
                id="test-1", violatedAssumption="A",
                targetHook="receive", protocolConsequence="X",
                faultClass="application-bug",
                recommendedHarness="do thing",
            ),
        ]
        assumptions = _extract_assumptions(scenarios, [])
        assert len(assumptions) == 1
        assert assumptions[0].checkType == "application-assumption-check"

    def test_deduplication(self):
        scenarios = [
            MisuseScenario(id="a", violatedAssumption="same", targetHook="x",
                           faultClass="application-bug", recommendedHarness="h"),
            MisuseScenario(id="b", violatedAssumption="same", targetHook="y",
                           faultClass="application-bug", recommendedHarness="h"),
        ]
        assumptions = _extract_assumptions(scenarios, [])
        assert len(assumptions) == 1

    def test_value_conservation_only_with_decimal(self):
        inp_no = OAppIntegrationInput(hasDecimalConversion=False)
        assert _value_conservation_invariants(inp_no) == []
        inp_yes = OAppIntegrationInput(hasDecimalConversion=True)
        assert len(_value_conservation_invariants(inp_yes)) == 2


# ── Hostile profiles ─────────────────────────────────────────────────


class TestHostileProfiles:
    def test_profiles_from_scenarios(self):
        scenarios = [
            MisuseScenario(id="x", category="receiver-revert", targetHook="receive"),
            MisuseScenario(id="y", category="compose-failure", targetHook="compose"),
        ]
        profiles = _generate_hostile_profiles(scenarios)
        names = {p.name for p in profiles}
        assert "RevertingReceiver" in names
        assert "FailingComposer" in names

    def test_unknown_category_skipped(self):
        scenarios = [MisuseScenario(id="z", category="made-up-cat", targetHook="x")]
        profiles = _generate_hostile_profiles(scenarios)
        assert profiles == []

    def test_fixture_profile_structure(self, hostile_reverting_oapp):
        assert hostile_reverting_oapp.name == "RevertingReceiver"
        assert "lzReceive" in hostile_reverting_oapp.targetHooks


# ── Validation ───────────────────────────────────────────────────────


class TestValidation:
    def test_empty_surface_name(self):
        inp = OAppIntegrationInput(
            surfaces=[IntegrationSurface(name="")],
        )
        errs = _validate_input(inp)
        assert any("empty name" in e for e in errs)

    def test_duplicate_surface_name(self):
        inp = OAppIntegrationInput(
            surfaces=[
                IntegrationSurface(name="x"),
                IntegrationSurface(name="x"),
            ],
        )
        errs = _validate_input(inp)
        assert any("Duplicate" in e for e in errs)

    def test_valid_input_no_errors(self, simple_receive_input):
        errs = _validate_input(simple_receive_input)
        assert errs == []


# ── Markdown rendering ───────────────────────────────────────────────


class TestMarkdownRendering:
    def test_header(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        md = _render_markdown(report)
        assert "# OApp Integration Misuse Analysis" in md

    def test_hook_inventory(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        md = _render_markdown(report)
        assert "## Hook Inventory" in md
        assert "lzReceive" in md

    def test_assumption_matrix(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        md = _render_markdown(report)
        assert "## Integration Assumption Matrix" in md

    def test_hostile_scenarios_section(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        md = _render_markdown(report)
        assert "## Hostile OApp Scenarios" in md

    def test_likely_outcomes(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        md = _render_markdown(report)
        assert "## Likely Outcomes" in md

    def test_harness_candidates(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        md = _render_markdown(report)
        assert "## Best Dynamic Harness Candidates" in md

    def test_risk_summary_in_md(self, simple_receive_input):
        report = analyze_oapp_integration_misuse(simple_receive_input)
        md = _render_markdown(report)
        assert "**Risk summary:**" in md

    def test_no_scenarios_message(self):
        report = OAppIntegrationReport()
        md = _render_markdown(report)
        assert "No hostile OApp scenarios detected" in md

    def test_validation_errors_shown(self):
        report = OAppIntegrationReport(validationErrors=["bad input"])
        md = _render_markdown(report)
        assert "## Validation Errors" in md
        assert "bad input" in md


# ── Output artefacts ─────────────────────────────────────────────────


class TestOutputArtefacts:
    def test_saves_json_file(self, tmp_path, simple_receive_input):
        analyze_oapp_integration_misuse(simple_receive_input, output_dir=tmp_path)
        assert (tmp_path / "oapp-integration-misuse.json").exists()

    def test_saves_md_file(self, tmp_path, simple_receive_input):
        analyze_oapp_integration_misuse(simple_receive_input, output_dir=tmp_path)
        assert (tmp_path / "oapp-integration-misuse.md").exists()

    def test_json_parseable(self, tmp_path, simple_receive_input):
        analyze_oapp_integration_misuse(simple_receive_input, output_dir=tmp_path)
        data = json.loads((tmp_path / "oapp-integration-misuse.json").read_text())
        assert "scenarios" in data
        assert "hostileProfiles" in data

    def test_report_json_serialisable(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        s = json.dumps(report.to_dict())
        assert '"scenarios"' in s


# ── Partial / empty inputs ───────────────────────────────────────────


class TestPartialInputs:
    def test_empty_input_no_crash(self):
        report = analyze_oapp_integration_misuse(OAppIntegrationInput())
        assert report.riskSummary

    def test_empty_input_gets_default_surfaces(self):
        report = analyze_oapp_integration_misuse(OAppIntegrationInput())
        assert len(report.surfaces) >= 1

    def test_protocol_only_gets_hooks(self):
        inp = OAppIntegrationInput(protocol="layerzero")
        report = analyze_oapp_integration_misuse(inp)
        names = {s.name for s in report.surfaces}
        assert "lzReceive" in names


# ── Scenario generators ─────────────────────────────────────────────


class TestScenarioGenerators:
    def test_generator_count(self):
        assert len(_SCENARIO_GENERATORS) >= 10

    def test_identity_trust_scenario(self):
        inp = OAppIntegrationInput(hasTrustedPeerMapping=True)
        report = analyze_oapp_integration_misuse(inp)
        ids = {s.id for s in report.scenarios}
        assert "identity-trust-misuse" in ids

    def test_clear_retry_scenario(self):
        inp = OAppIntegrationInput(hasRetryMechanism=True)
        report = analyze_oapp_integration_misuse(inp)
        ids = {s.id for s in report.scenarios}
        assert "clear-retry-replay-misuse" in ids

    def test_refund_scenario(self):
        inp = OAppIntegrationInput(hasRefundHandling=True)
        report = analyze_oapp_integration_misuse(inp)
        ids = {s.id for s in report.scenarios}
        assert "refund-address-misuse" in ids

    def test_delegate_scenario(self):
        inp = OAppIntegrationInput(hasDelegateConfig=True)
        report = analyze_oapp_integration_misuse(inp)
        ids = {s.id for s in report.scenarios}
        assert "delegate-config-misuse" in ids

    def test_inspector_scenario(self):
        inp = OAppIntegrationInput(hasMessageInspector=True)
        report = analyze_oapp_integration_misuse(inp)
        ids = {s.id for s in report.scenarios}
        assert "inspector-unexpected-reject" in ids


# ── Fault class distinction ──────────────────────────────────────────


class TestFaultClassDistinction:
    def test_protocol_bug_vs_app_bug(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        classes = {s.faultClass for s in report.scenarios}
        # Must distinguish these categories
        assert "dangerous-integration-assumption" in classes
        assert "application-bug" in classes

    def test_assumption_check_types(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        check_types = {a.checkType for a in report.assumptions}
        assert "protocol-assumption-check" in check_types
        assert "application-assumption-check" in check_types


# ── Likely-Outcomes summary coverage ─────────────────────────────────


class TestLikelyOutcomesSummary:
    """The 'Likely Outcomes' summary must not silently drop the highest-severity
    categories (identity-trust / partial-mutation are `critical`)."""

    @staticmethod
    def _outcomes_section(md: str) -> str:
        """Slice out the '## Likely Outcomes' section from rendered markdown."""
        marker = "## Likely Outcomes"
        start = md.index(marker) + len(marker)
        rest = md[start:]
        nxt = rest.find("\n## ")
        return rest if nxt == -1 else rest[:nxt]

    def test_critical_category_buckets_present(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        section = self._outcomes_section(_render_markdown(report))
        # Buckets for the two critical categories + delegate-misuse.
        assert "Unauthorized-Action" in section
        assert "State-Corruption" in section

    def test_critical_scenarios_summarised(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        section = self._outcomes_section(_render_markdown(report))
        # identity-trust (critical) and partial-mutation (critical) titles.
        assert "trusts cross-chain identity" in section
        assert "partially mutates state" in section

    def test_delegate_misuse_summarised(self, full_featured_input):
        report = analyze_oapp_integration_misuse(full_featured_input)
        section = self._outcomes_section(_render_markdown(report))
        assert "Delegate can modify critical OApp config" in section

    def test_every_generated_category_is_bucketed(self, full_featured_input):
        """No scenario category should be absent from the outcomes summary."""
        report = analyze_oapp_integration_misuse(full_featured_input)
        section = self._outcomes_section(_render_markdown(report))
        # Each scenario title present in the full report should surface in the
        # at-a-glance outcomes summary (every category maps to a bucket).
        for sc in report.scenarios:
            assert sc.title in section, f"{sc.category} dropped from Likely Outcomes"
