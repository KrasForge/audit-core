"""Tests for Phase 2.7 — Config Interaction Analysis."""
from __future__ import annotations

import json

import pytest

from audit_core.models import (
    ConfigEdge,
    ConfigInteractionInput,
    ConfigInteractionReport,
    ConfigNode,
    ConfigScenario,
    ConfigSurface,
    ResolutionTrace,
    SuspiciousTransition,
)
from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
    _SCENARIO_GENERATORS,
    PHASE,
    TIER_DEFAULT,
    TIER_OVERRIDE,
    _render_markdown,
    _setter_trusted,
    _validate_input,
    analyze_config_interactions,
    build_config_graph,
    compute_risk_summary,
    detect_suspicious_transitions,
    export_config_graph,
    precedence_rank,
    resolve_config,
    tier_for_era,
    trace_message_config,
    trace_message_config_across_eras,
)

# ── Fixtures ─────────────────────────────────────────────────────────


@pytest.fixture()
def default_only_input():
    """Config with defaults only — no overrides."""
    return ConfigInteractionInput(
        surfaces=[
            ConfigSurface(
                name="defaultSendLib",
                module="Endpoint",
                setter="owner",
                setterRole="owner",
                defaultValue="UlnV2",
            ),
            ConfigSurface(
                name="defaultReceiveLib",
                module="Endpoint",
                setter="owner",
                setterRole="owner",
                defaultValue="UlnV2",
            ),
        ],
        protocol="layerzero",
        sourceChain="ethereum",
        destChain="arbitrum",
        eras=["v1"],
    )


@pytest.fixture()
def override_input():
    """Config with an OApp override that beats the default."""
    return ConfigInteractionInput(
        surfaces=[
            ConfigSurface(
                name="defaultSendLib",
                module="Endpoint",
                setter="owner",
                setterRole="owner",
                defaultValue="UlnV2",
            ),
            ConfigSurface(
                name="oappSendLib",
                module="Endpoint",
                setter="oappAdmin",
                setterRole="delegate",
                defaultValue="UlnV2",
                overrideValue="UlnV3",
            ),
        ],
        protocol="layerzero",
        eras=["v1"],
    )


@pytest.fixture()
def grace_period_input():
    """Config with a grace period on a surface."""
    return ConfigInteractionInput(
        surfaces=[
            ConfigSurface(
                name="defaultSendLib",
                module="Endpoint",
                setter="owner",
                setterRole="owner",
                defaultValue="UlnV2",
                gracePeriod="48h",
            ),
        ],
        protocol="layerzero",
        eras=["v1", "v2"],
    )


@pytest.fixture()
def stale_config_input():
    """Multi-era config to test stale config with in-flight packets."""
    return ConfigInteractionInput(
        surfaces=[
            ConfigSurface(
                name="defaultSendLib",
                module="Endpoint",
                setter="owner",
                setterRole="owner",
                defaultValue="UlnV2",
            ),
            ConfigSurface(
                name="dvnSet",
                module="DVN",
                setter="admin",
                setterRole="admin",
                defaultValue="dvn-set-A",
            ),
        ],
        protocol="layerzero",
        eras=["era-old", "era-new"],
    )


@pytest.fixture()
def library_mismatch_input():
    """Send default / receive override mismatch."""
    return ConfigInteractionInput(
        surfaces=[
            ConfigSurface(
                name="defaultSendLib",
                module="Endpoint",
                setter="owner",
                setterRole="owner",
                defaultValue="UlnV2",
            ),
            ConfigSurface(
                name="receiveLib",
                module="Endpoint",
                setter="oappAdmin",
                setterRole="delegate",
                defaultValue="UlnV2",
                overrideValue="UlnV3",
            ),
        ],
        protocol="layerzero",
        eras=["v1"],
    )


@pytest.fixture()
def safe_grace_input():
    """Config change that is safe because of explicit grace handling."""
    return ConfigInteractionInput(
        surfaces=[
            ConfigSurface(
                name="defaultSendLib",
                module="Endpoint",
                setter="owner",
                setterRole="owner",
                defaultValue="UlnV2",
                gracePeriod="72h",
            ),
        ],
        protocol="layerzero",
        eras=["v1", "v2"],
        annotations={"owner": "trusted"},
    )


# ── Model defaults ──────────────────────────────────────────────────


class TestModels:
    def test_config_surface_defaults(self):
        s = ConfigSurface()
        assert s.name == ""
        assert s.module == ""
        assert s.gracePeriod == ""

    def test_config_node_defaults(self):
        n = ConfigNode()
        assert n.id == ""
        assert n.trusted is True

    def test_config_edge_defaults(self):
        e = ConfigEdge()
        assert e.edgeType == ""

    def test_resolution_trace_defaults(self):
        t = ResolutionTrace()
        assert t.chain == []
        assert t.resolvedValue == ""

    def test_config_scenario_defaults(self):
        s = ConfigScenario()
        assert s.severity == "medium"
        assert s.preconditions == []

    def test_suspicious_transition_defaults(self):
        t = SuspiciousTransition()
        assert t.mitigatedByGrace is False

    def test_config_interaction_input_defaults(self):
        i = ConfigInteractionInput()
        assert i.surfaces == []
        assert i.eras == []
        assert i.annotations == {}

    def test_report_to_dict(self):
        r = ConfigInteractionReport()
        d = r.to_dict()
        assert isinstance(d, dict)
        assert "surfaces" in d
        assert "scenarios" in d

    def test_report_json_roundtrip(self):
        r = ConfigInteractionReport(riskSummary="test")
        s = json.dumps(r.to_dict())
        d = json.loads(s)
        assert d["riskSummary"] == "test"


# ── Phase constant ───────────────────────────────────────────────────


class TestPhase:
    def test_phase_value(self):
        assert PHASE == "2.7"


# ── Precedence ───────────────────────────────────────────────────────


class TestPrecedence:
    def test_known_types_ordered(self):
        assert precedence_rank("protocol-default") < precedence_rank("endpoint-default")
        assert precedence_rank("endpoint-default") < precedence_rank("oapp-override")
        assert precedence_rank("oapp-override") < precedence_rank("owner-override")
        assert precedence_rank("owner-override") < precedence_rank("admin-override")

    def test_unknown_type_returns_neg(self):
        assert precedence_rank("something-random") == -1


# ── Setter trust ─────────────────────────────────────────────────────


class TestSetterTrust:
    def test_owner_trusted(self):
        assert _setter_trusted("owner", {}) is True

    def test_admin_trusted(self):
        assert _setter_trusted("admin", {}) is True

    def test_delegate_untrusted(self):
        assert _setter_trusted("delegate", {}) is False

    def test_annotation_override(self):
        assert _setter_trusted("delegate", {"delegate": "trusted"}) is True

    def test_annotation_untrusted(self):
        assert _setter_trusted("owner", {"owner": "untrusted"}) is False

    def test_unrecognised_role_defaults_untrusted(self):
        # #964: an unrecognised/empty role is a permissionless setter → untrusted.
        assert _setter_trusted("", {}) is False
        assert _setter_trusted("anyone", {}) is False
        assert _setter_trusted("relayer", {}) is False
        # Known privileged roles stay trusted.
        assert _setter_trusted("owner", {}) is True
        assert _setter_trusted("admin", {}) is True


# ── Config graph building ────────────────────────────────────────────


class TestBuildConfigGraph:
    def test_default_only_creates_nodes(self, default_only_input):
        nodes, edges = build_config_graph(default_only_input)
        node_ids = {n.id for n in nodes}
        assert "defaultSendLib::default" in node_ids
        assert "defaultReceiveLib::default" in node_ids

    def test_override_creates_precedence_edge(self, override_input):
        nodes, edges = build_config_graph(override_input)
        prec = [e for e in edges if e.edgeType == "precedence"]
        assert len(prec) >= 1
        assert any("override beats default" in e.label for e in prec)

    def test_setter_nodes_created(self, override_input):
        nodes, edges = build_config_graph(override_input)
        setter_edges = [e for e in edges if e.edgeType == "setter"]
        assert len(setter_edges) >= 1

    def test_untrusted_delegate_marked(self, override_input):
        nodes, _ = build_config_graph(override_input)
        delegate_nodes = [n for n in nodes if n.label == "oappAdmin"]
        assert len(delegate_nodes) == 1
        assert delegate_nodes[0].trusted is False

    def test_no_duplicate_node_ids(self, default_only_input):
        nodes, _ = build_config_graph(default_only_input)
        ids = [n.id for n in nodes]
        assert len(ids) == len(set(ids))

    def test_user_nodes_preserved(self):
        inp = ConfigInteractionInput(
            nodes=[ConfigNode(id="custom-1", label="Custom")],
            edges=[ConfigEdge(source="a", target="b", edgeType="dep")],
        )
        nodes, edges = build_config_graph(inp)
        assert any(n.id == "custom-1" for n in nodes)
        assert any(e.edgeType == "dep" for e in edges)


# ── Resolution tracer ────────────────────────────────────────────────


class TestResolutionTracer:
    def test_default_resolved(self):
        surfaces = [ConfigSurface(name="sendLib", defaultValue="UlnV2")]
        trace = resolve_config("sendLib", surfaces)
        assert trace.resolvedValue == "UlnV2"
        assert len(trace.chain) == 1

    def test_override_wins(self):
        surfaces = [ConfigSurface(
            name="sendLib", defaultValue="UlnV2", overrideValue="UlnV3",
        )]
        trace = resolve_config("sendLib", surfaces)
        assert trace.resolvedValue == "UlnV3"
        assert len(trace.chain) >= 1
        assert "override" in trace.chain[0]

    def test_unknown_key_empty(self):
        surfaces = [ConfigSurface(name="sendLib", defaultValue="UlnV2")]
        trace = resolve_config("unknown", surfaces)
        assert trace.resolvedValue == ""
        assert trace.chain == []

    def test_trace_message_config_returns_all_keys(self):
        surfaces = [
            ConfigSurface(name="sendLib", defaultValue="UlnV2"),
            ConfigSurface(name="recvLib", defaultValue="UlnV2"),
        ]
        traces = trace_message_config("msg-1", surfaces, era="v1")
        assert len(traces) == 2
        keys = {t.configKey for t in traces}
        assert "sendLib" in keys
        assert "recvLib" in keys

    def test_trace_era_propagated(self):
        surfaces = [ConfigSurface(name="x", defaultValue="y")]
        trace = resolve_config("x", surfaces, era="era-2", message_id="m1")
        assert trace.era == "era-2"
        assert trace.messageId == "m1"


# ── Scenario generators — default-only config ───────────────────────


class TestDefaultOnlyConfig:
    def test_no_era_transition_scenario(self, default_only_input):
        """Single era → no 'verify-old-commit-new' scenario."""
        report = analyze_config_interactions(default_only_input)
        ids = {s.id for s in report.scenarios}
        assert "verify-old-commit-new" not in ids

    def test_no_library_mismatch(self, default_only_input):
        report = analyze_config_interactions(default_only_input)
        ids = {s.id for s in report.scenarios}
        assert "send-default-receive-override" not in ids

    def test_has_fallback_scenario_not_triggered(self, default_only_input):
        """No overrides → no fallback-unintended-default."""
        report = analyze_config_interactions(default_only_input)
        ids = {s.id for s in report.scenarios}
        assert "fallback-unintended-default" not in ids

    def test_risk_not_from_era_transition(self, default_only_input):
        """Single era → no era-transition scenario."""
        report = analyze_config_interactions(default_only_input)
        ids = {s.id for s in report.scenarios}
        assert "verify-old-commit-new" not in ids


# ── Override beats default ───────────────────────────────────────────


class TestOverrideBeatsDefault:
    def test_override_in_graph(self, override_input):
        report = analyze_config_interactions(override_input)
        node_ids = {n.id for n in report.nodes}
        assert "oappSendLib::override" in node_ids

    def test_resolution_picks_override(self, override_input):
        report = analyze_config_interactions(override_input)
        oapp_traces = [t for t in report.resolutionTraces if t.configKey == "oappSendLib"]
        assert len(oapp_traces) == 1
        assert oapp_traces[0].resolvedValue == "UlnV3"

    def test_fallback_scenario_triggered(self, override_input):
        """Has override → fallback-unintended-default fires."""
        report = analyze_config_interactions(override_input)
        ids = {s.id for s in report.scenarios}
        assert "fallback-unintended-default" in ids

    def test_untrusted_setter_scenario(self, override_input):
        """Delegate setter → untrusted-setter scenario fires."""
        report = analyze_config_interactions(override_input)
        ids = {s.id for s in report.scenarios}
        assert any(i.startswith("untrusted-setter-") for i in ids)


# ── Grace period transition ──────────────────────────────────────────


class TestGracePeriodTransition:
    def test_grace_expiry_scenario_generated(self, grace_period_input):
        report = analyze_config_interactions(grace_period_input)
        ids = {s.id for s in report.scenarios}
        assert "grace-expiry-defaultSendLib" in ids

    def test_suspicious_transition_mitigated(self, grace_period_input):
        report = analyze_config_interactions(grace_period_input)
        mitigated = [t for t in report.suspiciousTransitions if t.mitigatedByGrace]
        assert len(mitigated) >= 1

    def test_era_transition_scenario(self, grace_period_input):
        report = analyze_config_interactions(grace_period_input)
        ids = {s.id for s in report.scenarios}
        assert "verify-old-commit-new" in ids


# ── Stale config with in-flight packet ───────────────────────────────


class TestStaleConfig:
    def test_verify_old_commit_new(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        ids = {s.id for s in report.scenarios}
        assert "verify-old-commit-new" in ids

    def test_suspicious_transitions_generated(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        assert len(report.suspiciousTransitions) >= 2  # one per surface per era pair

    def test_risk_critical(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        assert "critical" in report.riskSummary

    def test_in_flight_impact_described(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        for t in report.suspiciousTransitions:
            assert t.inFlightImpact


# ── Mismatched send/receive library ──────────────────────────────────


class TestLibraryMismatch:
    def test_send_default_receive_override(self, library_mismatch_input):
        report = analyze_config_interactions(library_mismatch_input)
        ids = {s.id for s in report.scenarios}
        assert "send-default-receive-override" in ids

    def test_receive_lib_mismatch(self, library_mismatch_input):
        report = analyze_config_interactions(library_mismatch_input)
        ids = {s.id for s in report.scenarios}
        assert "receive-lib-mismatch" in ids

    def test_both_high_severity(self, library_mismatch_input):
        report = analyze_config_interactions(library_mismatch_input)
        lib_scenarios = [s for s in report.scenarios
                         if s.id in ("send-default-receive-override", "receive-lib-mismatch")]
        for sc in lib_scenarios:
            assert sc.severity in ("high", "critical")


# ── False-positive control: safe grace handling ──────────────────────


class TestFalsePositiveControl:
    def test_grace_mitigates_transition(self, safe_grace_input):
        report = analyze_config_interactions(safe_grace_input)
        mitigated = [t for t in report.suspiciousTransitions if t.mitigatedByGrace]
        assert len(mitigated) >= 1

    def test_mitigated_risk_is_low(self, safe_grace_input):
        report = analyze_config_interactions(safe_grace_input)
        grace_transitions = [t for t in report.suspiciousTransitions
                             if t.changedSurface == "defaultSendLib"]
        for t in grace_transitions:
            assert t.risk == "low"

    def test_no_untrusted_setter_when_annotated_trusted(self, safe_grace_input):
        """Owner annotated as trusted → no untrusted-setter scenario."""
        report = analyze_config_interactions(safe_grace_input)
        ids = {s.id for s in report.scenarios}
        assert not any(i.startswith("untrusted-setter-") for i in ids)


# ── Scenario properties ─────────────────────────────────────────────


class TestScenarioProperties:
    def test_all_have_title(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        for sc in report.scenarios:
            assert sc.title

    def test_all_have_category(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        for sc in report.scenarios:
            assert sc.category

    def test_all_have_failure_mode(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        for sc in report.scenarios:
            assert sc.failureMode

    def test_all_have_hypothesis(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        for sc in report.scenarios:
            assert sc.hypothesis

    def test_all_have_invariant_test(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        for sc in report.scenarios:
            assert sc.invariantTest


# ── Risk scoring ─────────────────────────────────────────────────────


class TestRiskScoring:
    def test_no_scenarios_low(self):
        assert "low" in compute_risk_summary([])

    def test_critical_scenario(self):
        s = compute_risk_summary([ConfigScenario(severity="critical")])
        assert "critical" in s

    def test_high_scenario(self):
        s = compute_risk_summary([ConfigScenario(severity="high")])
        assert "high" in s

    def test_medium_only(self):
        s = compute_risk_summary([ConfigScenario(severity="medium")])
        assert "medium" in s

    def test_critical_trumps_high(self):
        s = compute_risk_summary([
            ConfigScenario(severity="high"),
            ConfigScenario(severity="critical"),
        ])
        assert "critical" in s


# ── Suspicious transitions ───────────────────────────────────────────


class TestSuspiciousTransitions:
    def test_no_eras_no_transitions(self):
        ts = detect_suspicious_transitions(
            [ConfigSurface(name="x", defaultValue="y")], [], {},
        )
        assert ts == []

    def test_single_era_no_transitions(self):
        ts = detect_suspicious_transitions(
            [ConfigSurface(name="x", defaultValue="y")], ["v1"], {},
        )
        assert ts == []

    def test_two_eras_one_surface(self):
        ts = detect_suspicious_transitions(
            [ConfigSurface(name="x", defaultValue="y")], ["v1", "v2"], {},
        )
        assert len(ts) == 1
        assert ts[0].fromEra == "v1"
        assert ts[0].toEra == "v2"

    def test_grace_mitigates(self):
        ts = detect_suspicious_transitions(
            [ConfigSurface(name="x", defaultValue="y", gracePeriod="24h")],
            ["v1", "v2"], {},
        )
        assert ts[0].mitigatedByGrace is True
        assert ts[0].risk == "low"


# ── Config graph export ─────────────────────────────────────────────


class TestExportConfigGraph:
    def test_export_structure(self):
        nodes = [ConfigNode(id="a", label="A")]
        edges = [ConfigEdge(source="a", target="b")]
        g = export_config_graph(nodes, edges)
        assert "nodes" in g
        assert "edges" in g
        assert len(g["nodes"]) == 1
        assert len(g["edges"]) == 1

    def test_export_json_serialisable(self):
        nodes = [ConfigNode(id="a", label="A")]
        edges = [ConfigEdge(source="a", target="b")]
        g = export_config_graph(nodes, edges)
        s = json.dumps(g)
        assert '"nodes"' in s


# ── Validation ───────────────────────────────────────────────────────


class TestValidation:
    def test_empty_surface_name(self):
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="")],
        )
        errs = _validate_input(inp)
        assert any("empty name" in e for e in errs)

    def test_duplicate_surface_name(self):
        inp = ConfigInteractionInput(
            surfaces=[
                ConfigSurface(name="x", defaultValue="a"),
                ConfigSurface(name="x", defaultValue="b"),
            ],
        )
        errs = _validate_input(inp)
        assert any("Duplicate" in e for e in errs)

    def test_empty_node_id(self):
        inp = ConfigInteractionInput(
            nodes=[ConfigNode(id="")],
        )
        errs = _validate_input(inp)
        assert any("empty id" in e for e in errs)

    def test_edge_missing_source(self):
        inp = ConfigInteractionInput(
            edges=[ConfigEdge(source="", target="b")],
        )
        errs = _validate_input(inp)
        assert any("missing source" in e.lower() for e in errs)

    def test_valid_input_no_errors(self, default_only_input):
        errs = _validate_input(default_only_input)
        assert errs == []


# ── Markdown rendering ───────────────────────────────────────────────


class TestMarkdownRendering:
    def test_header(self, default_only_input):
        report = analyze_config_interactions(default_only_input)
        md = _render_markdown(report)
        assert "# Config Interaction Analysis" in md

    def test_surface_inventory(self, default_only_input):
        report = analyze_config_interactions(default_only_input)
        md = _render_markdown(report)
        assert "## Config Surface Inventory" in md
        assert "defaultSendLib" in md

    def test_precedence_graph(self, override_input):
        report = analyze_config_interactions(override_input)
        md = _render_markdown(report)
        assert "## Precedence Graph Summary" in md

    def test_risky_setters_section(self, override_input):
        report = analyze_config_interactions(override_input)
        md = _render_markdown(report)
        assert "## Risky Setters" in md

    def test_transition_scenarios_section(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        md = _render_markdown(report)
        assert "## In-Flight Transition Scenarios" in md
        assert "[CRITICAL]" in md

    def test_suspicious_transitions_table(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        md = _render_markdown(report)
        assert "## Suspicious Transitions" in md

    def test_hypotheses_section(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        md = _render_markdown(report)
        assert "## Top Misconfiguration Hypotheses" in md

    def test_risk_summary_in_md(self, default_only_input):
        report = analyze_config_interactions(default_only_input)
        md = _render_markdown(report)
        assert "**Risk summary:**" in md

    def test_no_scenarios_message(self):
        report = ConfigInteractionReport()
        md = _render_markdown(report)
        assert "No dangerous config interaction scenarios detected" in md

    def test_no_surfaces_message(self):
        report = ConfigInteractionReport()
        md = _render_markdown(report)
        assert "No config surfaces provided" in md

    def test_validation_errors_shown(self):
        report = ConfigInteractionReport(validationErrors=["bad input"])
        md = _render_markdown(report)
        assert "## Validation Errors" in md
        assert "bad input" in md

    def test_resolution_traces_rendered(self, default_only_input):
        report = analyze_config_interactions(default_only_input)
        md = _render_markdown(report)
        assert "## Resolution Traces" in md


# ── Output artefacts ─────────────────────────────────────────────────


class TestOutputArtefacts:
    def test_saves_json_file(self, tmp_path, default_only_input):
        analyze_config_interactions(default_only_input, output_dir=tmp_path)
        assert (tmp_path / "config-interactions.json").exists()

    def test_saves_md_file(self, tmp_path, default_only_input):
        analyze_config_interactions(default_only_input, output_dir=tmp_path)
        assert (tmp_path / "config-interactions.md").exists()

    def test_json_parseable(self, tmp_path, default_only_input):
        analyze_config_interactions(default_only_input, output_dir=tmp_path)
        data = json.loads((tmp_path / "config-interactions.json").read_text())
        assert "surfaces" in data
        assert "scenarios" in data

    def test_report_json_serialisable(self, stale_config_input):
        report = analyze_config_interactions(stale_config_input)
        s = json.dumps(report.to_dict())
        assert '"scenarios"' in s


# ── Partial / empty inputs ───────────────────────────────────────────


class TestPartialInputs:
    def test_empty_input_no_crash(self):
        report = analyze_config_interactions(ConfigInteractionInput())
        assert report.riskSummary
        assert report.scenarios == []

    def test_surfaces_only_no_crash(self):
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="x", defaultValue="y")],
        )
        report = analyze_config_interactions(inp)
        assert report.riskSummary

    def test_eras_only_no_crash(self):
        inp = ConfigInteractionInput(eras=["v1", "v2"])
        report = analyze_config_interactions(inp)
        # verify-old-commit-new fires even with no surfaces
        ids = {s.id for s in report.scenarios}
        assert "verify-old-commit-new" in ids


# ── Scenario generator coverage ──────────────────────────────────────


class TestScenarioGenerators:
    def test_generator_count(self):
        """At least 9 scenario generators registered."""
        assert len(_SCENARIO_GENERATORS) >= 9

    def test_fee_lib_scenario(self):
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="feeLib", module="Treasury", defaultValue="FeeV1")],
        )
        report = analyze_config_interactions(inp)
        ids = {s.id for s in report.scenarios}
        assert "library-deregistration" in ids

    def test_executor_mismatch_scenario(self):
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="executorConfig", module="Executor", defaultValue="exec-1")],
        )
        report = analyze_config_interactions(inp)
        ids = {s.id for s in report.scenarios}
        assert "executor-mismatch" in ids

    def test_fee_lib_incompatible_scenario(self):
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="feeLib", module="Treasury", defaultValue="FeeV1")],
        )
        report = analyze_config_interactions(inp)
        ids = {s.id for s in report.scenarios}
        assert "fee-lib-incompatible" in ids


# ── Multi-era evaluation ─────────────────────────────────────────────


class TestMultiEra:
    def test_three_eras_two_transition_pairs(self):
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="x", defaultValue="y")],
            eras=["v1", "v2", "v3"],
        )
        ts = detect_suspicious_transitions(inp.surfaces, inp.eras, {})
        assert len(ts) == 2
        assert ts[0].fromEra == "v1" and ts[0].toEra == "v2"
        assert ts[1].fromEra == "v2" and ts[1].toEra == "v3"

    def test_multi_era_scenarios(self):
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="x", defaultValue="y")],
            eras=["v1", "v2", "v3"],
        )
        report = analyze_config_interactions(inp)
        ids = {s.id for s in report.scenarios}
        assert "verify-old-commit-new" in ids


# ── Custom annotations ───────────────────────────────────────────────


class TestAnnotations:
    def test_delegate_annotated_trusted(self):
        inp = ConfigInteractionInput(
            surfaces=[
                ConfigSurface(
                    name="oappSendLib", setter="delegateAddr",
                    setterRole="delegate", overrideValue="V3",
                ),
            ],
            annotations={"delegate": "trusted"},
        )
        report = analyze_config_interactions(inp)
        ids = {s.id for s in report.scenarios}
        assert not any(i.startswith("untrusted-setter-") for i in ids)

    def test_delegate_not_annotated_untrusted(self):
        inp = ConfigInteractionInput(
            surfaces=[
                ConfigSurface(
                    name="oappSendLib", setter="delegateAddr",
                    setterRole="delegate", overrideValue="V3",
                ),
            ],
        )
        report = analyze_config_interactions(inp)
        ids = {s.id for s in report.scenarios}
        assert any(i.startswith("untrusted-setter-") for i in ids)


# ── Override-only surfaces: no dangling precedence edge (#1839 MEDIUM) ──


class TestOverrideOnlyPrecedenceEdge:
    def test_no_precedence_edge_when_default_node_absent(self):
        """#1839: override-only surface (no defaultValue) must not emit a
        precedence edge whose source (`::default`) was never created."""
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="oappSendLib", overrideValue="V3")],
        )
        nodes, edges = build_config_graph(inp)
        node_ids = {n.id for n in nodes}
        # The ::default node was never created (defaultValue is empty).
        assert "oappSendLib::default" not in node_ids
        # ...so there must be no precedence edge dangling to it.
        prec = [e for e in edges if e.edgeType == "precedence"]
        assert prec == []

    def test_all_synthetic_edge_endpoints_resolve_override_only(self):
        """Every edge produced from surfaces must have both endpoints present
        among the nodes — the exact shape of `test_delegate_annotated_trusted`."""
        inp = ConfigInteractionInput(
            surfaces=[
                ConfigSurface(
                    name="oappSendLib", setter="delegateAddr",
                    setterRole="delegate", overrideValue="V3",
                ),
            ],
            annotations={"delegate": "trusted"},
        )
        nodes, edges = build_config_graph(inp)
        node_ids = {n.id for n in nodes}
        for e in edges:
            assert e.source in node_ids, f"dangling edge source: {e.source}"
            assert e.target in node_ids, f"dangling edge target: {e.target}"

    def test_export_graph_has_no_dangling_edges_override_only(self):
        """End-to-end: exported graph edges must all resolve to real nodes."""
        inp = ConfigInteractionInput(
            surfaces=[
                ConfigSurface(
                    name="oappSendLib", setter="delegateAddr",
                    setterRole="delegate", overrideValue="V3",
                ),
            ],
            annotations={"delegate": "trusted"},
        )
        report = analyze_config_interactions(inp)
        g = export_config_graph(report.nodes, report.edges)
        node_ids = {n["id"] for n in g["nodes"]}
        for e in g["edges"]:
            assert e["source"] in node_ids, f"dangling source {e['source']}"
            assert e["target"] in node_ids, f"dangling target {e['target']}"

    def test_precedence_edge_still_emitted_when_default_exists(self):
        """Regression guard: the normal both-default-and-override case must
        still produce a valid precedence edge."""
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="lib", defaultValue="V2", overrideValue="V3")],
        )
        nodes, edges = build_config_graph(inp)
        node_ids = {n.id for n in nodes}
        prec = [e for e in edges if e.edgeType == "precedence"]
        assert len(prec) == 1
        assert prec[0].source == "lib::default"
        assert prec[0].target == "lib::override"
        assert prec[0].source in node_ids

    def test_precedence_edge_emitted_when_default_is_user_node(self):
        """If the `::default` node is user-supplied, the precedence edge is
        valid and must be emitted even without a surface defaultValue."""
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="lib", overrideValue="V3")],
            nodes=[ConfigNode(id="lib::default", label="lib (default)")],
        )
        nodes, edges = build_config_graph(inp)
        node_ids = {n.id for n in nodes}
        prec = [e for e in edges if e.edgeType == "precedence"]
        assert len(prec) == 1
        assert prec[0].source == "lib::default"
        assert prec[0].source in node_ids
        assert prec[0].target in node_ids


# ── Risky Setters table excludes value nodes (#1839 LOW) ──────────────


class TestRiskySettersFilter:
    def _risky_section(self, md: str) -> str:
        after = md.split("## Risky Setters", 1)[1]
        return after.split("\n## ", 1)[0]

    def test_override_value_node_not_listed_as_setter(self, override_input):
        """#1839: the untrusted override *value* node ('oappSendLib (override)')
        must not appear in the Risky Setters table."""
        report = analyze_config_interactions(override_input)
        md = _render_markdown(report)
        section = self._risky_section(md)
        # The real untrusted setter is still listed.
        assert "oappAdmin" in section
        # The synthetic override value node must NOT be listed as a setter.
        assert "oappSendLib (override)" not in section

    def test_untrusted_value_node_excluded_setter_included(self):
        """A surface whose override value node is itself untrusted: the value
        node must be excluded from the table while the setter node stays."""
        inp = ConfigInteractionInput(
            surfaces=[
                ConfigSurface(
                    name="dvnSet", module="DVN", setter="relayerAddr",
                    setterRole="relayer", overrideValue="dvn-B",
                ),
            ],
        )
        nodes, _ = build_config_graph(inp)
        # Sanity: both the value node and the setter node are untrusted here.
        by_id = {n.id: n for n in nodes}
        assert by_id["dvnSet::override"].trusted is False
        assert by_id["setter::relayerAddr"].trusted is False

        report = analyze_config_interactions(inp)
        md = _render_markdown(report)
        section = self._risky_section(md)
        # Setter node is a real risky setter → listed.
        assert "relayerAddr" in section
        # The override value node is NOT a setter → excluded.
        assert "dvnSet (override)" not in section


# ── Library deregistration comment/behaviour (#1839 NIT) ──────────────


class TestLibraryDeregistrationBehaviour:
    def test_fires_for_lib_surface_with_override(self):
        """The corrected comment states the scenario fires for any lib-named
        surface regardless of override — lock that behaviour in."""
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(name="sendLib", defaultValue="V2", overrideValue="V3")],
        )
        report = analyze_config_interactions(inp)
        ids = {s.id for s in report.scenarios}
        assert "library-deregistration" in ids


# ── Resolution traces are era-consistent (#2526) ──────────────────────


def _supplying_node_id(trace) -> str:
    """Return the graph node id whose chain entry supplied `resolvedValue`."""
    for entry in trace.chain:
        node_id, _, value = entry.partition("=")
        if value == trace.resolvedValue:
            return node_id
    return ""


class TestEraConsistentResolution:
    def test_trace_era_matches_era_of_supplying_node(self):
        # A trace stamped eras[0] used to report the override value that
        # build_config_graph places in eras[-1], so the report claimed the old
        # era resolved to the new era's library — an auditor reading it would
        # model in-flight messages against the wrong config. (#2526)
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(
                name="sendLib", defaultValue="UlnV2", overrideValue="UlnV3",
                setterRole="owner", setter="owner",
            )],
            eras=["era-old", "era-new"],
        )
        report = analyze_config_interactions(inp)
        node_era = {n.id: n.era for n in report.nodes}
        assert node_era["sendLib::default"] == "era-old"
        assert node_era["sendLib::override"] == "era-new"

        for t in report.resolutionTraces:
            src = _supplying_node_id(t)
            assert src, f"no chain entry supplied {t.resolvedValue!r}"
            assert node_era[src] == t.era

    def test_one_trace_per_era_with_that_eras_value(self):
        # Both eras must be represented, each resolving to its own tier's
        # value — the old single trace hid the pre-transition value. (#2526)
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(
                name="sendLib", defaultValue="UlnV2", overrideValue="UlnV3",
                setterRole="owner", setter="owner",
            )],
            eras=["era-old", "era-new"],
        )
        report = analyze_config_interactions(inp)
        by_era = {t.era: t for t in report.resolutionTraces
                  if t.configKey == "sendLib"}
        assert set(by_era) == {"era-old", "era-new"}
        assert by_era["era-old"].resolvedValue == "UlnV2"
        assert by_era["era-new"].resolvedValue == "UlnV3"

    def test_production_default_override_eras_not_mislabelled(self):
        # build_config_input_from_scan emits eras=["default","override"], so
        # every rendered trace used to read 'Era: default' next to an
        # '[OVERRIDE:...]' value. (#2526)
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(
                name="sendLib", defaultValue="[DEFAULT:UlnV2]",
                overrideValue="[OVERRIDE:UlnV3]", setterRole="owner",
                setter="owner",
            )],
            eras=["default", "override"],
        )
        report = analyze_config_interactions(inp)
        default_trace = next(t for t in report.resolutionTraces
                             if t.era == "default")
        assert default_trace.resolvedValue == "[DEFAULT:UlnV2]"

    def test_override_only_surface_unset_in_earlier_era_is_explained(self):
        # An override-only surface has no value at the default tier; the empty
        # resolution must carry a reason rather than read as "no such config"
        # (empty ≠ clean). (#2526)
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(
                name="dvnSet", overrideValue="dvn-B", setterRole="owner",
                setter="owner",
            )],
            eras=["era-old", "era-new"],
        )
        report = analyze_config_interactions(inp)
        by_era = {t.era: t for t in report.resolutionTraces}
        assert by_era["era-old"].resolvedValue == ""
        assert by_era["era-old"].chain == []
        assert "override tier" in by_era["era-old"].notes
        assert by_era["era-new"].resolvedValue == "dvn-B"

    def test_tier_for_era_mapping(self):
        # Only the last era owns the override node, mirroring the era stamping
        # in build_config_graph. (#2526)
        eras = ["era-old", "era-mid", "era-new"]
        assert tier_for_era("era-old", eras) == TIER_DEFAULT
        assert tier_for_era("era-mid", eras) == TIER_DEFAULT
        assert tier_for_era("era-new", eras) == TIER_OVERRIDE
        # No era model (or an unknown era) → full precedence chain applies.
        assert tier_for_era("", []) == TIER_OVERRIDE
        assert tier_for_era("era-x", eras) == TIER_OVERRIDE

    def test_no_eras_yields_single_unlabelled_full_chain_trace(self):
        # Without an era model there is nothing to split by — one trace, no
        # era label, full precedence chain (the pre-#2526 behaviour).
        surfaces = [ConfigSurface(
            name="sendLib", defaultValue="UlnV2", overrideValue="UlnV3",
        )]
        traces = trace_message_config_across_eras("m1", surfaces, [])
        assert len(traces) == 1
        assert traces[0].era == ""
        assert traces[0].resolvedValue == "UlnV3"

    def test_single_era_still_resolves_override(self):
        # eras[0] is also eras[-1], so the one era carries the override node
        # and must resolve to it. (#2526)
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(
                name="sendLib", defaultValue="UlnV2", overrideValue="UlnV3",
            )],
            eras=["v1"],
        )
        report = analyze_config_interactions(inp)
        assert len(report.resolutionTraces) == 1
        assert report.resolutionTraces[0].era == "v1"
        assert report.resolutionTraces[0].resolvedValue == "UlnV3"

    def test_markdown_distinguishes_traces_per_era(self):
        # Two traces for one key need distinguishable headings, else the
        # report shows the same section twice with different values. (#2526)
        inp = ConfigInteractionInput(
            surfaces=[ConfigSurface(
                name="sendLib", defaultValue="UlnV2", overrideValue="UlnV3",
            )],
            eras=["era-old", "era-new"],
        )
        md = _render_markdown(analyze_config_interactions(inp))
        assert "### sendLib @ era-old" in md
        assert "### sendLib @ era-new" in md
