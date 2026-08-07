"""Tests for Phase 2.6 — Message lifecycle analysis."""

from __future__ import annotations

import json

import pytest

from audit_core.models import (
    ChannelDescriptor,
    EdgeCaseScenario,
    MessageLifecycleInput,
    MessageLifecycleReport,
    MsgLifecycleState,
    MsgTransition,
    PacketField,
    ReplayClass,
)
from audit_core.phases.p2_threat_modeling.message_lifecycle_analysis import (
    _DEFAULT_REPLAY_CLASSES,
    _DEFAULT_STATES,
    _DEFAULT_TRANSITIONS,
    REPLAY_CATEGORIES,
    _build_state_index,
    _build_transition_map,
    _compute_risk_summary,
    _detect_duplicate_transitions,
    _has_config_evidence,
    _has_encoding_evidence,
    _render_markdown,
    analyze_message_lifecycle,
    generate_fuzz_seeds,
    generate_scenario_skeletons,
    get_protocol_lifecycle,
    list_protocol_lifecycles,
    register_protocol_lifecycle,
    validate_packet_fields,
)

# ═══════════════════════════════════════════════════════════════════════
#  Fixtures
# ═══════════════════════════════════════════════════════════════════════


@pytest.fixture()
def simple_nonce_input():
    """Simple monotonic-nonce protocol (no GUID)."""
    return MessageLifecycleInput(
        channel=ChannelDescriptor(
            channelId="ch-1",
            sourceChain="EVM",
            destChain="Soroban",
            protocol="simple-bridge",
        ),
        nonceSemantics="monotonic per-channel uint64",
        guidSemantics="",
        packetFields=[
            PacketField(name="srcChain", type="uint32"),
            PacketField(name="dstChain", type="uint32"),
            PacketField(name="nonce", type="uint64"),
            PacketField(name="sender", type="address"),
            PacketField(name="receiver", type="address"),
            PacketField(name="payload", type="bytes"),
        ],
    )


@pytest.fixture()
def guid_and_nonce_input():
    """Protocol with both GUID and nonce."""
    return MessageLifecycleInput(
        channel=ChannelDescriptor(
            channelId="lz-101-102",
            sourceChain="Ethereum",
            destChain="Arbitrum",
            protocol="layerzero",
        ),
        nonceSemantics="monotonic per-channel uint64",
        guidSemantics="keccak256(sender, nonce)",
        payloadHashSemantics="keccak256(payload)",
        packetFields=[
            PacketField(name="nonce", type="uint64"),
            PacketField(name="guid", type="bytes32"),
            PacketField(name="srcEid", type="uint32"),
            PacketField(name="dstEid", type="uint32"),
            PacketField(name="sender", type="bytes32"),
            PacketField(name="payload", type="bytes"),
        ],
    )


@pytest.fixture()
def malformed_packet_input():
    """Input with malformed packet field definitions."""
    return MessageLifecycleInput(
        packetFields=[
            PacketField(name="", type="uint256"),
            PacketField(name="amount", type="money"),
            PacketField(name="sender", type="address"),
            PacketField(name="sender", type="bytes32"),  # duplicate
        ],
    )


@pytest.fixture()
def duplicate_delivery_allowed_input():
    """Protocol where duplicate payload is allowed but duplicate delivery is not."""
    return MessageLifecycleInput(
        channel=ChannelDescriptor(protocol="dedup-bridge"),
        nonceSemantics="monotonic",
        guidSemantics="keccak256(sender, nonce)",
        packetFields=[
            PacketField(name="nonce", type="uint64"),
            PacketField(name="guid", type="bytes32"),
            PacketField(name="payload", type="bytes"),
        ],
    )


# ═══════════════════════════════════════════════════════════════════════
#  Model dataclass tests
# ═══════════════════════════════════════════════════════════════════════


class TestModels:
    def test_packet_field_defaults(self):
        f = PacketField()
        assert f.name == ""
        assert f.required is True

    def test_channel_descriptor_defaults(self):
        c = ChannelDescriptor()
        assert c.identityFields == []

    def test_lifecycle_state_defaults(self):
        s = MsgLifecycleState()
        assert s.terminal is False

    def test_transition_defaults(self):
        t = MsgTransition()
        assert t.guard == ""

    def test_replay_class_defaults(self):
        r = ReplayClass()
        assert r.mitigations == []

    def test_edge_case_scenario_defaults(self):
        e = EdgeCaseScenario()
        assert e.preconditions == []
        assert e.transitionSequence == []

    def test_message_lifecycle_input_defaults(self):
        inp = MessageLifecycleInput()
        assert inp.channel.channelId == ""
        assert inp.packetFields == []

    def test_report_to_dict(self):
        r = MessageLifecycleReport(
            channel=ChannelDescriptor(channelId="ch-1"),
            edgeCases=[EdgeCaseScenario(id="MLA-001", title="test")],
        )
        d = r.to_dict()
        assert d["channel"]["channelId"] == "ch-1"
        assert d["edgeCases"][0]["id"] == "MLA-001"

    def test_report_json_roundtrip(self):
        r = MessageLifecycleReport(
            channel=ChannelDescriptor(protocol="ibc"),
        )
        s = json.dumps(r.to_dict())
        parsed = json.loads(s)
        assert parsed["channel"]["protocol"] == "ibc"


# ═══════════════════════════════════════════════════════════════════════
#  Packet field validation
# ═══════════════════════════════════════════════════════════════════════


class TestPacketFieldValidation:
    def test_valid_fields_no_errors(self):
        fields = [
            PacketField(name="nonce", type="uint64"),
            PacketField(name="payload", type="bytes"),
        ]
        assert validate_packet_fields(fields) == []

    def test_empty_name_error(self):
        fields = [PacketField(name="", type="uint256")]
        errs = validate_packet_fields(fields)
        assert len(errs) == 1
        assert "empty name" in errs[0]

    def test_unknown_type_error(self):
        fields = [PacketField(name="amount", type="money")]
        errs = validate_packet_fields(fields)
        assert len(errs) == 1
        assert "unknown type" in errs[0].lower()

    def test_duplicate_name_error(self):
        fields = [
            PacketField(name="sender", type="address"),
            PacketField(name="sender", type="bytes32"),
        ]
        errs = validate_packet_fields(fields)
        assert any("Duplicate" in e for e in errs)

    def test_empty_type_ok(self):
        """Empty type is allowed (field documented but type unknown)."""
        fields = [PacketField(name="custom", type="")]
        assert validate_packet_fields(fields) == []

    def test_malformed_fixture(self, malformed_packet_input):
        errs = validate_packet_fields(malformed_packet_input.packetFields)
        assert len(errs) >= 2  # empty name + unknown type + duplicate


# ═══════════════════════════════════════════════════════════════════════
#  State machine helpers
# ═══════════════════════════════════════════════════════════════════════


class TestStateMachineHelpers:
    def test_build_state_index(self):
        idx = _build_state_index(_DEFAULT_STATES)
        assert "created" in idx
        assert "completed" in idx
        assert idx["completed"].terminal is True

    def test_build_transition_map(self):
        m = _build_transition_map(_DEFAULT_TRANSITIONS)
        assert "created" in m
        assert any(t.toState == "sent" for t in m["created"])

    def test_detect_no_duplicates(self):
        dupes = _detect_duplicate_transitions(_DEFAULT_TRANSITIONS)
        assert dupes == []

    def test_detect_duplicates(self):
        ts = [
            MsgTransition(fromState="a", toState="b", action="go"),
            MsgTransition(fromState="a", toState="b", action="go"),
        ]
        dupes = _detect_duplicate_transitions(ts)
        assert len(dupes) == 1
        assert "Duplicate" in dupes[0]


# ═══════════════════════════════════════════════════════════════════════
#  Protocol lifecycle registry
# ═══════════════════════════════════════════════════════════════════════


class TestProtocolRegistry:
    def test_builtin_protocols(self):
        names = list_protocol_lifecycles()
        assert "layerzero" in names
        assert "ibc" in names

    def test_get_layerzero(self):
        result = get_protocol_lifecycle("layerzero")
        assert result is not None
        states, transitions = result
        assert any(s.name == "nilified" for s in states)

    def test_get_ibc(self):
        result = get_protocol_lifecycle("ibc")
        assert result is not None
        states, transitions = result
        assert any(s.name == "acknowledged" for s in states)

    def test_get_unknown_returns_none(self):
        assert get_protocol_lifecycle("nonexistent") is None

    def test_register_custom(self):
        def my_lifecycle():
            return [MsgLifecycleState(name="init")], [MsgTransition(fromState="init", toState="done", action="run")]
        register_protocol_lifecycle("custom-test", my_lifecycle)
        result = get_protocol_lifecycle("custom-test")
        assert result is not None
        assert result[0][0].name == "init"


# ═══════════════════════════════════════════════════════════════════════
#  Simple monotonic nonce protocol
# ═══════════════════════════════════════════════════════════════════════


class TestSimpleNonceProtocol:
    def test_produces_edge_cases(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        assert len(report.edgeCases) > 0

    def test_nonce_replay_detected(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        titles = {ec.title for ec in report.edgeCases}
        assert "Replay under same nonce" in titles

    def test_out_of_order_nonce_detected(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        titles = {ec.title for ec in report.edgeCases}
        assert "Out-of-order nonce progression" in titles

    def test_no_guid_scenarios_without_guid(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        titles = {ec.title for ec in report.edgeCases}
        assert "Replay under same GUID" not in titles
        assert "Same payload under different GUID" not in titles

    def test_sequential_ids(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        for i, ec in enumerate(report.edgeCases, 1):
            assert ec.id == f"MLA-{i:03d}"

    def test_uses_default_states(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        state_names = {s.name for s in report.states}
        assert "created" in state_names
        assert "delivered" in state_names

    def test_validation_no_errors(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        assert report.validationErrors == []

    def test_risk_summary_present(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        assert report.riskSummary
        assert "heuristic" in report.riskSummary.lower()


# ═══════════════════════════════════════════════════════════════════════
#  Protocol with GUID + nonce both present
# ═══════════════════════════════════════════════════════════════════════


class TestGuidAndNonceProtocol:
    def test_guid_replay_detected(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        titles = {ec.title for ec in report.edgeCases}
        assert "Replay under same GUID" in titles

    def test_nonce_replay_detected(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        titles = {ec.title for ec in report.edgeCases}
        assert "Replay under same nonce" in titles

    def test_same_payload_different_guid(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        titles = {ec.title for ec in report.edgeCases}
        assert "Same payload under different GUID" in titles

    def test_more_edge_cases_than_nonce_only(self, simple_nonce_input, guid_and_nonce_input):
        r_nonce = analyze_message_lifecycle(simple_nonce_input)
        r_both = analyze_message_lifecycle(guid_and_nonce_input)
        assert len(r_both.edgeCases) > len(r_nonce.edgeCases)

    def test_uses_layerzero_lifecycle(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        # layerzero lifecycle has a nilify transition from verified
        has_nilify = any(
            t.fromState == "verified" and t.action == "nilify"
            for t in report.transitions
        )
        assert has_nilify

    def test_all_edge_cases_have_harness(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        for ec in report.edgeCases:
            assert ec.recommendedHarness, f"{ec.id} missing harness"

    def test_all_edge_cases_have_replay_class(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        for ec in report.edgeCases:
            assert ec.replayClass, f"{ec.id} missing replay class"

    def test_replay_classes_in_known_categories(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        for ec in report.edgeCases:
            assert ec.replayClass in REPLAY_CATEGORIES, (
                f"{ec.id} has unknown replay class {ec.replayClass}"
            )


# ═══════════════════════════════════════════════════════════════════════
#  Duplicate transition detection
# ═══════════════════════════════════════════════════════════════════════


class TestDuplicateTransitionDetection:
    def test_user_duplicate_transitions_flagged(self):
        dup_transitions = [
            MsgTransition(fromState="a", toState="b", action="go", guard="g1"),
            MsgTransition(fromState="a", toState="b", action="go", guard="g2"),
        ]
        inp = MessageLifecycleInput(
            states=[MsgLifecycleState(name="a"), MsgLifecycleState(name="b")],
            transitions=dup_transitions,
        )
        report = analyze_message_lifecycle(inp)
        assert any("Duplicate transition" in e for e in report.validationErrors)

    def test_no_false_duplicates_default(self):
        inp = MessageLifecycleInput()
        report = analyze_message_lifecycle(inp)
        dup_errors = [e for e in report.validationErrors if "Duplicate" in e]
        assert dup_errors == []


# ═══════════════════════════════════════════════════════════════════════
#  Malformed packet schema → validation errors
# ═══════════════════════════════════════════════════════════════════════


class TestMalformedPacketSchema:
    def test_produces_validation_errors(self, malformed_packet_input):
        report = analyze_message_lifecycle(malformed_packet_input)
        assert len(report.validationErrors) >= 2

    def test_still_generates_edge_cases(self, malformed_packet_input):
        """Malformed schema does not prevent analysis from running."""
        report = analyze_message_lifecycle(malformed_packet_input)
        assert len(report.edgeCases) > 0

    def test_report_serialisable_with_errors(self, malformed_packet_input):
        report = analyze_message_lifecycle(malformed_packet_input)
        s = json.dumps(report.to_dict())
        parsed = json.loads(s)
        assert len(parsed["validationErrors"]) >= 2


# ═══════════════════════════════════════════════════════════════════════
#  False-positive control: duplicate payload allowed, duplicate delivery not
# ═══════════════════════════════════════════════════════════════════════


class TestFalsePositiveControl:
    def test_duplicate_payload_flagged_as_medium(self, duplicate_delivery_allowed_input):
        """Duplicate payload under different GUID is flagged but only Medium severity."""
        report = analyze_message_lifecycle(duplicate_delivery_allowed_input)
        dup_payload = [
            ec for ec in report.edgeCases
            if ec.title == "Same payload under different GUID"
        ]
        assert len(dup_payload) == 1
        assert dup_payload[0].severityHypothesis == "Medium"

    def test_duplicate_delivery_flagged_as_critical(self, duplicate_delivery_allowed_input):
        """Clear-twice (duplicate delivery) is flagged as Critical."""
        report = analyze_message_lifecycle(duplicate_delivery_allowed_input)
        clear_twice = [
            ec for ec in report.edgeCases
            if ec.title == "Clear twice"
        ]
        assert len(clear_twice) == 1
        assert clear_twice[0].severityHypothesis == "Critical"

    def test_delivery_replay_class_on_clear_twice(self, duplicate_delivery_allowed_input):
        report = analyze_message_lifecycle(duplicate_delivery_allowed_input)
        clear_twice = [
            ec for ec in report.edgeCases
            if ec.title == "Clear twice"
        ]
        assert clear_twice[0].replayClass == "delivery-replay"


# ═══════════════════════════════════════════════════════════════════════
#  Partial / empty inputs
# ═══════════════════════════════════════════════════════════════════════


class TestPartialInputs:
    def test_empty_input_is_not_applicable(self):
        # Was "defaults loaded". Loading the default 12-state lifecycle for a
        # caller that asserted nothing is how a single-chain target with no
        # bridge and no messaging got a CRITICAL risk summary. (#3471)
        report = analyze_message_lifecycle(MessageLifecycleInput())
        assert isinstance(report, MessageLifecycleReport)
        assert report.status == "not-applicable"
        assert "no cross-chain message surface" in report.skippedReason
        assert report.states == [] and report.transitions == []
        assert report.edgeCases == [] and report.riskSummary == ""

    def test_only_channel_no_crash(self):
        inp = MessageLifecycleInput(
            channel=ChannelDescriptor(protocol="unknown-proto"),
        )
        report = analyze_message_lifecycle(inp)
        assert len(report.edgeCases) > 0

    def test_no_nonce_no_guid_fewer_scenarios(self):
        inp = MessageLifecycleInput()
        report = analyze_message_lifecycle(inp)
        titles = {ec.title for ec in report.edgeCases}
        assert "Replay under same nonce" not in titles
        assert "Replay under same GUID" not in titles


# ═══════════════════════════════════════════════════════════════════════
#  Edge-case scenario properties
# ═══════════════════════════════════════════════════════════════════════


class TestEdgeCaseProperties:
    def test_all_have_safety_invariant(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        for ec in report.edgeCases:
            assert ec.safetyInvariant, f"{ec.id} missing safetyInvariant"

    def test_all_have_failure_mode(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        for ec in report.edgeCases:
            assert ec.failureMode, f"{ec.id} missing failureMode"

    def test_all_have_severity(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        for ec in report.edgeCases:
            assert ec.severityHypothesis in ("Critical", "High", "Medium", "Low", "Info"), (
                f"{ec.id} has unexpected severity: {ec.severityHypothesis}"
            )

    def test_all_have_preconditions(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        for ec in report.edgeCases:
            assert len(ec.preconditions) > 0, f"{ec.id} missing preconditions"

    def test_all_have_transition_sequence(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        for ec in report.edgeCases:
            assert len(ec.transitionSequence) > 0, f"{ec.id} missing transitionSequence"


# ═══════════════════════════════════════════════════════════════════════
#  Replay class coverage
# ═══════════════════════════════════════════════════════════════════════


class TestReplayClassCoverage:
    def test_default_replay_classes_cover_all_categories(self):
        cats = {rc.category for rc in _DEFAULT_REPLAY_CLASSES}
        for cat in REPLAY_CATEGORIES:
            assert cat in cats, f"Missing default replay class for {cat}"

    def test_report_includes_replay_classes(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        assert len(report.replayClasses) >= len(REPLAY_CATEGORIES)

    def test_edge_cases_span_multiple_replay_classes(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        classes_used = {ec.replayClass for ec in report.edgeCases}
        assert len(classes_used) >= 3, (
            f"Expected ≥3 replay classes, got {classes_used}"
        )


# ═══════════════════════════════════════════════════════════════════════
#  Risk scoring
# ═══════════════════════════════════════════════════════════════════════


class TestRiskScoring:
    def test_no_edge_cases_low_risk(self):
        s = _compute_risk_summary([])
        assert "no edge case" in s.lower() or "low" in s.lower()

    def test_critical_edge_case(self):
        ec = EdgeCaseScenario(severityHypothesis="Critical")
        s = _compute_risk_summary([ec])
        assert "CRITICAL" in s

    def test_high_edge_case(self):
        ec = EdgeCaseScenario(severityHypothesis="High")
        s = _compute_risk_summary([ec])
        assert "HIGH" in s

    def test_medium_only(self):
        ec = EdgeCaseScenario(severityHypothesis="Medium")
        s = _compute_risk_summary([ec])
        assert "MEDIUM" in s

    def test_hypotheses_label(self):
        ec = EdgeCaseScenario(severityHypothesis="High")
        s = _compute_risk_summary([ec])
        assert "hypothes" in s.lower()


# ═══════════════════════════════════════════════════════════════════════
#  Fuzz seed / scenario skeleton generation
# ═══════════════════════════════════════════════════════════════════════


class TestFuzzAndSkeletons:
    def test_fuzz_seeds_from_report(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        seeds = generate_fuzz_seeds(report)
        assert len(seeds) == len(report.edgeCases)
        for seed in seeds:
            assert "scenarioId" in seed
            assert "fuzzTarget" in seed

    def test_scenario_skeletons_from_report(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        skeletons = generate_scenario_skeletons(report)
        assert len(skeletons) == len(report.edgeCases)
        for sk in skeletons:
            assert "testName" in sk
            assert "assertion" in sk

    def test_empty_report_empty_seeds(self):
        report = MessageLifecycleReport()
        assert generate_fuzz_seeds(report) == []
        assert generate_scenario_skeletons(report) == []


# ═══════════════════════════════════════════════════════════════════════
#  Markdown rendering
# ═══════════════════════════════════════════════════════════════════════


class TestMarkdownRendering:
    def test_header(self):
        r = MessageLifecycleReport()
        md = _render_markdown(r)
        assert "# Message Lifecycle Analysis Report" in md

    def test_channel_identity(self):
        r = MessageLifecycleReport(
            channel=ChannelDescriptor(channelId="ch-42", protocol="ibc"),
        )
        md = _render_markdown(r)
        assert "Channel Identity" in md
        assert "ch-42" in md
        assert "ibc" in md

    def test_lifecycle_diagram(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        md = _render_markdown(report)
        assert "Lifecycle Diagram Summary" in md
        assert "| From |" in md

    def test_edge_case_matrix(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        md = _render_markdown(report)
        assert "Edge-Case Matrix" in md
        assert "MLA-001" in md

    def test_highest_priority_section(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        md = _render_markdown(report)
        assert "Highest-Priority" in md

    def test_harness_templates(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        md = _render_markdown(report)
        assert "Recommended Harness Templates" in md

    def test_risk_summary_in_md(self, guid_and_nonce_input):
        report = analyze_message_lifecycle(guid_and_nonce_input)
        md = _render_markdown(report)
        assert "Risk Summary" in md

    def test_no_channel_descriptor(self):
        r = MessageLifecycleReport()
        md = _render_markdown(r)
        assert "No channel descriptor provided" in md

    def test_validation_errors_section(self, malformed_packet_input):
        report = analyze_message_lifecycle(malformed_packet_input)
        md = _render_markdown(report)
        assert "Validation Errors" in md

    def test_no_evidence_no_encoding_or_config_findings(self):
        """Custom states with no verified/committed/cleared, no nonce/guid, and
        no encoding/config evidence: state-gated generators stay silent AND the
        encoding/config generators no longer fire unconditionally (issue #991)."""
        inp = MessageLifecycleInput(
            states=[MsgLifecycleState(name="alpha")],
            transitions=[MsgTransition(fromState="alpha", toState="alpha", action="loop")],
        )
        report = analyze_message_lifecycle(inp)
        # Verify-twice / commit-twice / clear-twice should NOT appear
        titles = {ec.title for ec in report.edgeCases}
        assert "Verify twice" not in titles
        assert "Commit twice" not in titles
        assert "Clear twice" not in titles
        # Encoding/config generators must NOT fire without evidence.
        assert "Config change mid-flight" not in titles
        assert "Malformed or ambiguous encoding" not in titles
        assert "Truncated payload acceptance" not in titles
        assert "Dual-valid encodings for same logical message" not in titles


# ═══════════════════════════════════════════════════════════════════════
#  Output artefacts
# ═══════════════════════════════════════════════════════════════════════


class TestOutputArtefacts:
    def test_saves_raw_file(self, tmp_path, simple_nonce_input):
        analyze_message_lifecycle(simple_nonce_input, output_dir=tmp_path)
        raw_file = tmp_path / "raw" / "message-lifecycle.txt"
        assert raw_file.exists()
        content = raw_file.read_text()
        assert "Message Lifecycle Analysis Report" in content

    def test_report_json_serialisable(self, simple_nonce_input):
        report = analyze_message_lifecycle(simple_nonce_input)
        s = json.dumps(report.to_dict())
        parsed = json.loads(s)
        assert "edgeCases" in parsed
        assert "states" in parsed


# ═══════════════════════════════════════════════════════════════════════
#  Custom user-supplied states
# ═══════════════════════════════════════════════════════════════════════


class TestCustomStates:
    def test_user_states_override_defaults(self):
        custom_states = [
            MsgLifecycleState(name="pending"),
            MsgLifecycleState(name="verified"),
            MsgLifecycleState(name="committed"),
            MsgLifecycleState(name="cleared"),
            MsgLifecycleState(name="done", terminal=True),
        ]
        custom_transitions = [
            MsgTransition(fromState="pending", toState="verified", action="verify"),
            MsgTransition(fromState="verified", toState="committed", action="commit"),
            MsgTransition(fromState="committed", toState="cleared", action="clear"),
            MsgTransition(fromState="cleared", toState="done", action="finalise"),
        ]
        inp = MessageLifecycleInput(
            states=custom_states,
            transitions=custom_transitions,
            nonceSemantics="monotonic",
        )
        report = analyze_message_lifecycle(inp)
        state_names = {s.name for s in report.states}
        assert "pending" in state_names
        assert "created" not in state_names  # default not loaded

    def test_user_transitions_preserved(self):
        custom_states = [
            MsgLifecycleState(name="a"),
            MsgLifecycleState(name="b"),
        ]
        custom_transitions = [
            MsgTransition(fromState="a", toState="b", action="go"),
        ]
        inp = MessageLifecycleInput(
            states=custom_states,
            transitions=custom_transitions,
        )
        report = analyze_message_lifecycle(inp)
        assert len(report.transitions) == 1
        assert report.transitions[0].action == "go"


# ═══════════════════════════════════════════════════════════════════════
#  Encoding / config evidence gating (issue #991)
# ═══════════════════════════════════════════════════════════════════════

_ENCODING_TITLES = {
    "Malformed or ambiguous encoding",
    "Truncated payload acceptance",
    "Dual-valid encodings for same logical message",
}
_CONFIG_TITLE = "Config change mid-flight"


class TestEncodingConfigEvidenceGating:
    """The encoding/config hypotheses must be gated on real evidence rather
    than emitted unconditionally at High severity for every run (#991)."""

    def test_empty_channel_no_unconditional_high(self):
        """An empty message channel must not report >=HIGH risk from these
        four generators."""
        report = analyze_message_lifecycle(MessageLifecycleInput())
        titles = {ec.title for ec in report.edgeCases}
        assert _ENCODING_TITLES.isdisjoint(titles)
        assert _CONFIG_TITLE not in titles
        # No leftover High/Critical from the gated generators on an empty input.
        assert not any(
            ec.title in _ENCODING_TITLES | {_CONFIG_TITLE}
            for ec in report.edgeCases
        )

    def test_packet_fields_are_encoding_evidence(self):
        """Declared packet fields imply a wire encoding: encoding generators fire."""
        inp = MessageLifecycleInput(
            packetFields=[PacketField(name="payload", type="bytes")],
        )
        titles = {ec.title for ec in analyze_message_lifecycle(inp).edgeCases}
        assert _ENCODING_TITLES.issubset(titles)
        # ...but with no config evidence the config generator stays silent.
        assert _CONFIG_TITLE not in titles

    def test_payload_hash_semantics_are_encoding_evidence(self):
        inp = MessageLifecycleInput(payloadHashSemantics="keccak256(payload)")
        titles = {ec.title for ec in analyze_message_lifecycle(inp).edgeCases}
        assert _ENCODING_TITLES.issubset(titles)

    def test_notes_encoding_hint_is_evidence(self):
        inp = MessageLifecycleInput(notes="packets are ABI-encoded on the wire")
        titles = {ec.title for ec in analyze_message_lifecycle(inp).edgeCases}
        assert _ENCODING_TITLES.issubset(titles)

    def test_channel_version_is_config_evidence(self):
        inp = MessageLifecycleInput(channel=ChannelDescriptor(version="v2"))
        titles = {ec.title for ec in analyze_message_lifecycle(inp).edgeCases}
        assert _CONFIG_TITLE in titles
        # No encoding evidence → encoding generators stay silent.
        assert _ENCODING_TITLES.isdisjoint(titles)

    def test_config_notes_hint_is_config_evidence(self):
        inp = MessageLifecycleInput(notes="delivery validated against config era")
        titles = {ec.title for ec in analyze_message_lifecycle(inp).edgeCases}
        assert _CONFIG_TITLE in titles

    def test_full_evidence_emits_all_four(self):
        """With both encoding and config evidence, all four generators emit."""
        inp = MessageLifecycleInput(
            channel=ChannelDescriptor(version="v2"),
            payloadHashSemantics="keccak256(payload)",
            packetFields=[PacketField(name="payload", type="bytes")],
        )
        titles = {ec.title for ec in analyze_message_lifecycle(inp).edgeCases}
        assert _ENCODING_TITLES.issubset(titles)
        assert _CONFIG_TITLE in titles


# ═══════════════════════════════════════════════════════════════════════
#  Short-substring hint gating — "era"/"version"/"abi" must not fire on prose
#  (issue #1838; re-defence of the #991 evidence gating)
# ═══════════════════════════════════════════════════════════════════════


class TestShortSubstringHintGating:
    """Short tokens that are substrings of common English words must be matched
    on word boundaries, not as bare substrings, so benign prose does not
    re-inflate heuristic risk to HIGH."""

    # --- config false positives (previously via "era" / "version" substrings) --

    def test_operator_generate_prose_not_config_evidence(self):
        """"operator"/"generate" contain "era" but are not config evidence."""
        inp = MessageLifecycleInput(
            notes="The operator will generate a settlement report",
        )
        assert _has_config_evidence(inp) is False

    def test_conversion_prose_not_config_evidence(self):
        """"conversion" contains "version" but is not config evidence."""
        inp = MessageLifecycleInput(notes="token conversion happens off-chain")
        assert _has_config_evidence(inp) is False

    def test_operator_generate_prose_no_config_scenario(self):
        inp = MessageLifecycleInput(
            notes="The operator will generate a settlement report",
        )
        titles = {ec.title for ec in analyze_message_lifecycle(inp).edgeCases}
        assert _CONFIG_TITLE not in titles

    def test_config_prose_risk_not_high(self):
        """A benign note must not float overall heuristic risk to HIGH.

        Uses custom non-triggering states so the *only* possible High/Critical
        would come from the config/era generator — which must stay gated off.
        """
        inp = MessageLifecycleInput(
            states=[MsgLifecycleState(name="alpha")],
            transitions=[MsgTransition(fromState="alpha", toState="alpha", action="loop")],
            notes="Several operators iterate over the conversion queue",
        )
        report = analyze_message_lifecycle(inp)
        assert "HIGH" not in report.riskSummary
        assert "CRITICAL" not in report.riskSummary

    # --- encoding false positives (previously via "abi" substring) ----------

    def test_capabilities_prose_not_encoding_evidence(self):
        """"capabilities"/"abilities" contain "abi" but are not encoding evidence."""
        inp = MessageLifecycleInput(notes="relayer capabilities are limited")
        assert _has_encoding_evidence(inp) is False

    def test_capabilities_prose_no_encoding_scenarios(self):
        inp = MessageLifecycleInput(notes="relayer capabilities are limited")
        titles = {ec.title for ec in analyze_message_lifecycle(inp).edgeCases}
        assert _ENCODING_TITLES.isdisjoint(titles)

    def test_config_evidence_via_transition_prose_not_falsely_triggered(self):
        """Caller transitions whose text merely contains "era"/"version" inside
        larger words are not config evidence."""
        inp = MessageLifecycleInput(
            states=[MsgLifecycleState(name="alpha"), MsgLifecycleState(name="beta")],
            transitions=[
                MsgTransition(
                    fromState="alpha", toState="beta",
                    action="operate", guard="several conversions complete",
                ),
            ],
        )
        assert _has_config_evidence(inp) is False

    # --- true positives preserved (whole-word matches still fire) -----------

    def test_era_whole_word_is_config_evidence(self):
        """"era" as a standalone word is still real config evidence."""
        inp = MessageLifecycleInput(notes="message bound to era 5 validation set")
        assert _has_config_evidence(inp) is True

    def test_version_whole_word_is_config_evidence(self):
        inp = MessageLifecycleInput(notes="protocol version bump before delivery")
        assert _has_config_evidence(inp) is True

    def test_abi_whole_word_is_encoding_evidence(self):
        """"abi" as a standalone token (no other encoding hint) still fires."""
        inp = MessageLifecycleInput(notes="payload is abi tagged")
        assert _has_encoding_evidence(inp) is True

    def test_era_whole_word_via_transition_is_config_evidence(self):
        inp = MessageLifecycleInput(
            states=[MsgLifecycleState(name="alpha"), MsgLifecycleState(name="beta")],
            transitions=[
                MsgTransition(
                    fromState="alpha", toState="beta",
                    action="rotate", guard="new era begins",
                ),
            ],
        )
        assert _has_config_evidence(inp) is True


# ═══════════════════════════════════════════════════════════════════════
#  Risk-summary level must track the actual max severity (issue #1838 low)
# ═══════════════════════════════════════════════════════════════════════


class TestRiskSummaryMaxSeverity:
    def test_low_only_not_floored_to_medium(self):
        s = _compute_risk_summary([EdgeCaseScenario(severityHypothesis="Low")])
        assert "LOW" in s
        assert "MEDIUM" not in s

    def test_info_only_not_floored_to_medium(self):
        s = _compute_risk_summary([EdgeCaseScenario(severityHypothesis="Info")])
        assert "INFO" in s
        assert "MEDIUM" not in s

    def test_low_and_info_reports_low(self):
        s = _compute_risk_summary([
            EdgeCaseScenario(severityHypothesis="Low"),
            EdgeCaseScenario(severityHypothesis="Info"),
        ])
        assert "Heuristic risk: LOW" in s

    def test_medium_still_reported_medium(self):
        """Existing Medium behaviour is unchanged."""
        s = _compute_risk_summary([
            EdgeCaseScenario(severityHypothesis="Medium"),
            EdgeCaseScenario(severityHypothesis="Low"),
        ])
        assert "Heuristic risk: MEDIUM" in s

    def test_high_still_wins_over_low(self):
        s = _compute_risk_summary([
            EdgeCaseScenario(severityHypothesis="High"),
            EdgeCaseScenario(severityHypothesis="Low"),
        ])
        assert "Heuristic risk: HIGH" in s


# ═══════════════════════════════════════════════════════════════════════
#  Channel render guard — chains-only descriptor must render (issue #1838 low)
# ═══════════════════════════════════════════════════════════════════════


class TestChannelRenderGuard:
    def test_chains_only_channel_renders_block(self):
        """A descriptor with only source/dest chains must render, not be dropped
        as "No channel descriptor provided."."""
        r = MessageLifecycleReport(
            channel=ChannelDescriptor(sourceChain="EVM", destChain="Soroban"),
        )
        md = _render_markdown(r)
        assert "No channel descriptor provided" not in md
        assert "EVM" in md
        assert "Soroban" in md

    def test_version_only_channel_renders_block(self):
        r = MessageLifecycleReport(channel=ChannelDescriptor(version="v2"))
        md = _render_markdown(r)
        assert "No channel descriptor provided" not in md
        assert "v2" in md

    def test_identity_fields_only_channel_renders_block(self):
        r = MessageLifecycleReport(
            channel=ChannelDescriptor(identityFields=["srcEid", "dstEid"]),
        )
        md = _render_markdown(r)
        assert "No channel descriptor provided" not in md
        assert "srcEid" in md

    def test_truly_empty_channel_still_reports_absent(self):
        r = MessageLifecycleReport()
        md = _render_markdown(r)
        assert "No channel descriptor provided" in md


# ═══════════════════════════════════════════════════════════════════════
#  Dead-code removal guard (issue #1838 nit)
# ═══════════════════════════════════════════════════════════════════════


class TestDeadCodeRemoved:
    def test_has_transition_helper_removed(self):
        import audit_core.phases.p2_threat_modeling.message_lifecycle_analysis as mla

        assert not hasattr(mla, "_has_transition")


# ═══════════════════════════════════════════════════════════════════════
#  Scanned config surfaces are config-era evidence (issue #2525)
# ═══════════════════════════════════════════════════════════════════════


class TestScannedConfigSurfaceEvidence:
    """The config-era generator was gated only on fields no shipped entry point
    populates (channel.version / notes / caller states+transitions), so
    'Config change mid-flight' could never fire from a real CLI or MCP run even
    when the cross-chain scan had proved setSendLibrary()/setConfig() exist —
    the class was advertised in replayClasses but never in edgeCases. (#2525)"""

    def test_scanned_config_surfaces_emit_config_scenario(self):
        # A scan that found config setters must reach the generator: without the
        # signal the auditor never sees the config-era replay hypothesis. (#2525)
        from audit_core.models import ConfigSurfaceHit

        report = analyze_message_lifecycle(
            MessageLifecycleInput(),
            config_surfaces=[
                ConfigSurfaceHit(name="defaultSendLib", setter="setSendLibrary"),
                ConfigSurfaceHit(name="oappConfig", setter="setConfig"),
            ],
        )
        titles = {ec.title for ec in report.edgeCases}
        assert _CONFIG_TITLE in titles

    def test_bare_surface_names_are_also_evidence(self):
        # Callers holding only names (not ConfigSurfaceHit objects) must be able
        # to supply the same evidence. (#2525)
        titles = {
            ec.title
            for ec in analyze_message_lifecycle(
                MessageLifecycleInput(), config_surfaces=["setConfig"],
            ).edgeCases
        }
        assert _CONFIG_TITLE in titles

    def test_scanned_surfaces_named_in_preconditions(self):
        # The scenario must name the setters that create the era boundary, so the
        # hypothesis points at concrete code rather than staying generic. (#2525)
        report = analyze_message_lifecycle(
            MessageLifecycleInput(), config_surfaces=["setSendLibrary", "setConfig"],
        )
        ec = next(e for e in report.edgeCases if e.title == _CONFIG_TITLE)
        joined = " ".join(ec.preconditions)
        assert "setSendLibrary" in joined
        assert "setConfig" in joined

    def test_config_surfaces_do_not_leak_into_encoding_generators(self):
        # The signal is structural, not smuggled through notes: a setter whose
        # name contains an encoding hint must not fire the encoding scenarios,
        # which would be three fabricated High findings. (#2525)
        titles = {
            ec.title
            for ec in analyze_message_lifecycle(
                MessageLifecycleInput(), config_surfaces=["setEncodingLib"],
            ).edgeCases
        }
        assert _CONFIG_TITLE in titles
        assert _ENCODING_TITLES.isdisjoint(titles)

    def test_no_config_surfaces_keeps_scenario_gated(self):
        # A scan that found no config surface is not evidence: the #991 gating
        # must survive — empty ≠ configurable. (#2525)
        for surfaces in (None, [], ()):
            titles = {
                ec.title
                for ec in analyze_message_lifecycle(
                    MessageLifecycleInput(), config_surfaces=surfaces,
                ).edgeCases
            }
            assert _CONFIG_TITLE not in titles

    def test_malformed_config_surfaces_degrade(self):
        # A malformed signal must degrade to "no evidence", never raise and kill
        # the phase. (#2525)
        for surfaces in (object(), 7, b"setConfig", ""):
            report = analyze_message_lifecycle(
                MessageLifecycleInput(), config_surfaces=surfaces,
            )
            titles = {ec.title for ec in report.edgeCases}
            assert _CONFIG_TITLE not in titles

    def test_single_bare_name_is_one_surface(self):
        # A lone name must be read as one surface, not as a sequence of
        # characters that would print "s, e, t, C, ..." into the scenario. (#2525)
        report = analyze_message_lifecycle(
            MessageLifecycleInput(), config_surfaces="setConfig",
        )
        ec = next(e for e in report.edgeCases if e.title == _CONFIG_TITLE)
        assert "Config surfaces in scope: setConfig" in " ".join(ec.preconditions)

    def test_unnamed_surface_hit_still_counts_as_evidence(self):
        # A hit the scanner could not name is still proof a config setter exists;
        # dropping it would silently lose the evidence. (#2525)
        from audit_core.models import ConfigSurfaceHit

        report = analyze_message_lifecycle(
            MessageLifecycleInput(),
            config_surfaces=[ConfigSurfaceHit(file="Endpoint.sol", line=42)],
        )
        assert _CONFIG_TITLE in {ec.title for ec in report.edgeCases}

    def test_has_config_evidence_accepts_surface_labels(self):
        # The evidence helper itself must accept the scanned surfaces, so every
        # caller of the gate agrees on what counts as evidence. (#2525)
        assert _has_config_evidence(MessageLifecycleInput(), ["setConfig"]) is True
        assert _has_config_evidence(MessageLifecycleInput(), []) is False
