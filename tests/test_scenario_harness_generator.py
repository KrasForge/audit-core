"""Regression tests for Phase 2.10 scenario_harness_generator (#1809).

These tests feed the *real* upstream artifact shapes — produced by
``OAppIntegrationReport`` / ``ConfigInteractionReport`` /
``AssumptionLivenessReport`` ``.to_dict()`` (all of which serialise their
scenario lists under the shared ``"scenarios"`` key) — rather than the
hand-built legacy keys, and assert each artifact is routed to the generator
that owns its shape (no dead readers, no mislabeling).
"""

from __future__ import annotations

import json

from audit_core.models import (
    AssumptionLivenessReport,
    ConfigInteractionReport,
    ConfigScenario,
    EdgeCaseScenario,
    LivenessScenario,
    MessageLifecycleReport,
    MisuseScenario,
    OAppIntegrationReport,
    RecoveryPath,
    ScenarioHarnessInput,
    SemanticMismatch,
    SuspiciousTransition,
    VmSemanticDiffReport,
)
from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
    generate_scenario_harnesses,
)


def _write(path, report) -> str:
    path.write_text(json.dumps(report.to_dict()))
    return str(path)


# ── Real OApp artifact routing (HIGH #1) ─────────────────────────────────


def _oapp_report() -> OAppIntegrationReport:
    return OAppIntegrationReport(scenarios=[
        MisuseScenario(
            id="oapp-drop-compose",
            title="Malicious OApp drops compose message",
            targetHook="lzCompose",
            violatedAssumption="compose always delivered",
            faultClass="griefing",
            category="composition",
            severity="high",
            protocolConsequence="stuck funds",
            oappConsequence="lost message",
            preconditions=["attacker controls destination OApp"],
            recommendedHarness="Fuzz lzCompose with reverting receiver",
        ),
    ])


def test_real_oapp_artifact_produces_oapp_harnesses(tmp_path):
    art = _write(tmp_path / "oapp-integration-misuse.json", _oapp_report())
    inp = ScenarioHarnessInput(protocol="layerzero", framework="foundry",
                               priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    oapp = [s for s in result.scenarios if s.sourcePhase == "oapp-integration-misuse"]
    # Before #1809 this generator read a key no producer emits → 0 harnesses.
    assert len(oapp) == 1
    assert oapp[0].id == "H-oapp-oapp-drop-compose"
    assert oapp[0].category == "oapp-misuse"


def test_real_oapp_scenario_not_mislabeled_as_liveness(tmp_path):
    art = _write(tmp_path / "oapp-integration-misuse.json", _oapp_report())
    inp = ScenarioHarnessInput(priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    # The shared "scenarios" key must not be swallowed by the liveness generator.
    assert not any(s.sourcePhase == "assumption-liveness" for s in result.scenarios)
    assert all(s.sourcePhase == "oapp-integration-misuse" for s in result.scenarios)


def test_oapp_harness_maps_recommendedHarness_and_preconditions(tmp_path):
    art = _write(tmp_path / "oapp-integration-misuse.json", _oapp_report())
    inp = ScenarioHarnessInput(priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    sc = next(s for s in result.scenarios if s.sourcePhase == "oapp-integration-misuse")
    # Real MisuseScenario fields flow through (was lost when reading the dead key).
    assert sc.assertionSteps == ["Fuzz lzCompose with reverting receiver"]
    assert sc.preConditions == ["attacker controls destination OApp"]
    assert any("endpoint mock" in step for step in sc.setupSteps)


# ── Real config artifact routing (HIGH #2) ───────────────────────────────


def _config_report() -> ConfigInteractionReport:
    return ConfigInteractionReport(
        scenarios=[
            ConfigScenario(
                id="cfg-grace-race",
                title="Grace period race",
                description="Rate limit lowered while messages in flight",
                category="config-drift",
                severity="high",
                failureMode="messages revert mid-flight",
                affectedModules=["RateLimiter"],
                hypothesis="lowering the cap strands in-flight value",
                invariantTest="assert inflight <= cap",
            ),
        ],
        suspiciousTransitions=[
            SuspiciousTransition(
                id="tr-era-bump",
                fromEra="v1",
                toEra="v2",
                changedSurface="peer mapping",
                risk="peer swapped under an in-flight nonce",
                inFlightImpact="message replays to wrong peer",
            ),
        ],
    )


def test_real_config_artifact_produces_config_harnesses(tmp_path):
    art = _write(tmp_path / "config-interaction.json", _config_report())
    inp = ScenarioHarnessInput(framework="foundry", priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    cfg = [s for s in result.scenarios if s.sourcePhase == "config-interaction"]
    # Was 0 (read a nonexistent "conflicts" key). Now: 1 scenario + 1 transition.
    assert len(cfg) == 2
    assert all(s.category == "config-conflict" for s in cfg)
    ids = {s.id for s in cfg}
    assert ids == {"H-cfg-0", "H-cfg-1"}
    # The suspiciousTransition's risk text drives one harness description.
    assert any("peer swapped" in s.actionSteps[0] for s in cfg)


def test_real_config_scenario_not_mislabeled_as_liveness(tmp_path):
    art = _write(tmp_path / "config-interaction.json", _config_report())
    inp = ScenarioHarnessInput(priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    assert not any(s.sourcePhase == "assumption-liveness" for s in result.scenarios)


# ── Liveness isinstance guard (MEDIUM) ───────────────────────────────────


def test_liveness_null_scenarios_does_not_crash(tmp_path):
    art = tmp_path / "assumption-liveness.json"
    art.write_text(json.dumps({"scenarios": None}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(art)])
    # Before the guard this raised TypeError: 'NoneType' is not iterable.
    result = generate_scenario_harnesses(inp)
    assert result.scenarios == []


def test_liveness_int_scenarios_does_not_crash(tmp_path):
    art = tmp_path / "assumption-liveness.json"
    art.write_text(json.dumps({"scenarios": 5}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(art)])
    result = generate_scenario_harnesses(inp)
    assert result.scenarios == []


def test_malformed_liveness_does_not_abort_other_generators(tmp_path):
    bad = tmp_path / "assumption-liveness.json"
    bad.write_text(json.dumps({"scenarios": None}))
    sm = tmp_path / "state-machine.json"
    sm.write_text(json.dumps({"risks": [
        {"category": "no-access-control", "function": "setOwner",
         "description": "unguarded owner setter", "severity": "high"},
    ]}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(bad), str(sm)])
    result = generate_scenario_harnesses(inp)
    # A single malformed artifact must not kill the whole run.
    assert any(s.sourcePhase == "state-machine-analysis" for s in result.scenarios)


# ── Real assumption-liveness artifact still routes to liveness ────────────


def test_real_liveness_artifact_produces_liveness_harnesses(tmp_path):
    report = AssumptionLivenessReport(scenarios=[
        LivenessScenario(
            id="no-traffic",
            title="No traffic for extended period",
            triggeringAssumptions=["A-001"],
            symptoms=["stale cache"],
            category="low-traffic",
            severity="medium",
            recoveryPath=RecoveryPath(steps=["send heartbeat"]),
            recommendedTests=["advance time 30d"],
        ),
    ])
    art = _write(tmp_path / "assumption-liveness.json", report)
    inp = ScenarioHarnessInput(priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    assert len(result.scenarios) == 1
    assert result.scenarios[0].sourcePhase == "assumption-liveness"
    assert result.scenarios[0].id == "H-no-traffic"


def test_mixed_real_artifacts_route_to_distinct_generators(tmp_path):
    liveness = _write(tmp_path / "assumption-liveness.json",
                      AssumptionLivenessReport(scenarios=[
                          LivenessScenario(id="lv1", title="liveness",
                                           triggeringAssumptions=["A"],
                                           category="low-traffic"),
                      ]))
    oapp = _write(tmp_path / "oapp-integration-misuse.json", _oapp_report())
    config = _write(tmp_path / "config-interaction.json", _config_report())
    inp = ScenarioHarnessInput(priorArtifacts=[liveness, oapp, config])
    result = generate_scenario_harnesses(inp)
    phases = sorted({s.sourcePhase for s in result.scenarios})
    assert phases == ["assumption-liveness", "config-interaction",
                      "oapp-integration-misuse"]
    # Each artifact routed to exactly its own generator — no double counting.
    by_phase = {}
    for s in result.scenarios:
        by_phase.setdefault(s.sourcePhase, 0)
        by_phase[s.sourcePhase] += 1
    assert by_phase["assumption-liveness"] == 1
    assert by_phase["oapp-integration-misuse"] == 1
    assert by_phase["config-interaction"] == 2


# ── Run-global id uniqueness across artifacts (Low/nit) ──────────────────


def test_config_ids_unique_across_multiple_artifacts(tmp_path):
    a = tmp_path / "config-a.json"
    a.write_text(json.dumps({"conflicts": [{"description": "c-a", "severity": "low"}]}))
    b = tmp_path / "config-b.json"
    b.write_text(json.dumps({"conflicts": [{"description": "c-b", "severity": "low"}]}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(a), str(b)])
    result = generate_scenario_harnesses(inp)
    cfg_ids = [s.id for s in result.scenarios if s.sourcePhase == "config-interaction"]
    # Per-artifact enumerate collided both at "H-cfg-0"; a run-global counter
    # keeps them distinct.
    assert cfg_ids == ["H-cfg-0", "H-cfg-1"]
    assert len(set(cfg_ids)) == len(cfg_ids)


def test_message_lifecycle_ids_unique_across_artifacts(tmp_path):
    a = tmp_path / "msg-a.json"
    a.write_text(json.dumps({"edgeCases": [{"description": "e-a"}]}))
    b = tmp_path / "msg-b.json"
    b.write_text(json.dumps({"edgeCases": [{"description": "e-b"}]}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(a), str(b)])
    result = generate_scenario_harnesses(inp)
    msg_ids = [s.id for s in result.scenarios if s.sourcePhase == "message-lifecycle"]
    assert msg_ids == ["H-msg-0", "H-msg-1"]


def test_state_machine_ids_unique_across_artifacts(tmp_path):
    a = tmp_path / "sm-a.json"
    a.write_text(json.dumps({"risks": [{"function": "f", "description": "r-a"}]}))
    b = tmp_path / "sm-b.json"
    b.write_text(json.dumps({"risks": [{"function": "g", "description": "r-b"}]}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(a), str(b)])
    result = generate_scenario_harnesses(inp)
    sm_ids = [s.id for s in result.scenarios if s.sourcePhase == "state-machine-analysis"]
    assert sm_ids == ["H-sm-0", "H-sm-1"]


# ── Back-compat: legacy hand-built keys still honoured ───────────────────


def test_legacy_hostile_scenarios_still_read(tmp_path):
    art = tmp_path / "oapp.json"
    art.write_text(json.dumps({"hostileScenarios": [
        {"id": "h1", "title": "Hostile", "severity": "critical"},
    ]}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(art)])
    result = generate_scenario_harnesses(inp)
    assert any(s.id == "H-oapp-h1" for s in result.scenarios)


def test_legacy_conflicts_still_read(tmp_path):
    art = tmp_path / "config.json"
    art.write_text(json.dumps({"conflicts": [
        {"description": "legacy conflict", "severity": "medium"},
    ]}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(art)])
    result = generate_scenario_harnesses(inp)
    cfg = [s for s in result.scenarios if s.sourcePhase == "config-interaction"]
    assert len(cfg) == 1
    assert "legacy conflict" in cfg[0].actionSteps[0]


# ── Real vm-semantic-diff / message-lifecycle artifacts (#2506) ───────────


def _vm_diff_report() -> VmSemanticDiffReport:
    return VmSemanticDiffReport(mismatches=[
        SemanticMismatch(
            id="M-1",
            category="arithmetic",
            sourceEnv="move",
            destEnv="evm",
            difference="u128 saturating vs uint256 wrapping",
            impact="silent value loss",
            riskScore=0.9,
        ),
    ])


def test_real_vm_diff_artifact_carries_mismatch_content(tmp_path):
    # `SemanticMismatch` has no `description`/`mismatch` field, so the generator
    # fell through to the `f"diff-{idx}"` placeholder: every real
    # vm-semantic-diff run emitted a content-free "Harness: VM mismatch —
    # diff-0" that tells an auditor nothing about what actually differs. (#2506)
    art = _write(tmp_path / "vm-semantic-diff.json", _vm_diff_report())
    inp = ScenarioHarnessInput(framework="foundry", priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    vm = [s for s in result.scenarios if s.sourcePhase == "vm-semantic-diff"]
    assert len(vm) == 1
    assert "u128 saturating vs uint256 wrapping" in vm[0].title
    assert "u128 saturating vs uint256 wrapping" in vm[0].actionSteps[0]
    assert any("silent value loss" in a for a in vm[0].assertionSteps)
    # traceability back to the mismatch, not a positional placeholder
    assert vm[0].sourceArtifact == "M-1"


def test_real_vm_diff_severity_follows_risk_score(tmp_path):
    # `SemanticMismatch` carries `riskScore`, not `severity`, so a 0.9-risk
    # arithmetic mismatch reached p5 harness prioritisation as the flat "medium"
    # default. (#2506)
    art = _write(tmp_path / "vm-semantic-diff.json", _vm_diff_report())
    inp = ScenarioHarnessInput(priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    vm = next(s for s in result.scenarios if s.sourcePhase == "vm-semantic-diff")
    assert vm.severity == "high"


def test_vm_diff_without_risk_score_keeps_medium_default(tmp_path):
    # An unscored mismatch must not be guessed into a band — withhold the
    # signal and keep the explicit default. (#2506)
    art = tmp_path / "vm.json"
    art.write_text(json.dumps({"mismatches": [{"difference": "d", "riskScore": 0.0}]}))
    inp = ScenarioHarnessInput(priorArtifacts=[str(art)])
    result = generate_scenario_harnesses(inp)
    vm = next(s for s in result.scenarios if s.sourcePhase == "vm-semantic-diff")
    assert vm.severity == "medium"


def test_vm_diff_null_diffs_key_still_reads_mismatches(tmp_path):
    # `.get("diffs", ...)` returns the stored value for a present-but-null key,
    # so an artifact carrying both keys silently dropped every mismatch. (#2506)
    art = tmp_path / "vm.json"
    art.write_text(json.dumps({
        "diffs": None,
        "mismatches": [{"id": "M-9", "difference": "wrapping", "riskScore": 0.9}],
    }))
    inp = ScenarioHarnessInput(priorArtifacts=[str(art)])
    result = generate_scenario_harnesses(inp)
    vm = [s for s in result.scenarios if s.sourcePhase == "vm-semantic-diff"]
    assert len(vm) == 1
    assert vm[0].sourceArtifact == "M-9"


def test_real_message_lifecycle_carries_severity_hypothesis(tmp_path):
    # `EdgeCaseScenario` carries `severityHypothesis`, not `severity`, so a
    # critical replay edge case was handed to p5 as "medium" — the harness that
    # should be run first gets deprioritised. (#2506)
    report = MessageLifecycleReport(edgeCases=[
        EdgeCaseScenario(
            id="EC-1",
            title="replay same nonce",
            failureMode="message applied twice",
            severityHypothesis="critical",
        ),
    ])
    art = _write(tmp_path / "message-lifecycle.json", report)
    inp = ScenarioHarnessInput(priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    msg = [s for s in result.scenarios if s.sourcePhase == "message-lifecycle"]
    assert len(msg) == 1
    assert msg[0].severity == "critical"
    assert "replay same nonce" in msg[0].title
    assert msg[0].sourceArtifact == "EC-1"


def test_message_lifecycle_untitled_edge_falls_back_to_failure_mode(tmp_path):
    # An edge case whose `title` serialises empty must still describe itself
    # rather than degrade to the "edge-0" placeholder. (#2506)
    report = MessageLifecycleReport(edgeCases=[
        EdgeCaseScenario(id="EC-2", failureMode="stuck in flight",
                         severityHypothesis="high"),
    ])
    art = _write(tmp_path / "message-lifecycle.json", report)
    inp = ScenarioHarnessInput(priorArtifacts=[art])
    result = generate_scenario_harnesses(inp)
    msg = next(s for s in result.scenarios if s.sourcePhase == "message-lifecycle")
    assert "stuck in flight" in msg.title
    assert msg.severity == "high"


# ── Severity normalisation / producer content / degradation (#2497, #2502, #2553)


def test_message_lifecycle_severity_hypothesis_is_lower_cased(tmp_path):
    # message_lifecycle_analysis emits `severityHypothesis` title-cased
    # ("Critical"), so the harness carried "Critical" while every sibling
    # generator in the same report emitted "critical" — one severity band split
    # into two buckets, and a consumer matching the exact string ranks the
    # critical replay harness as unknown. (#2497)
    report = MessageLifecycleReport(edgeCases=[
        EdgeCaseScenario(id="EC-3", title="replay under same nonce",
                         severityHypothesis="Critical"),
        EdgeCaseScenario(id="EC-4", title="stuck in flight",
                         severityHypothesis="High"),
    ])
    art = _write(tmp_path / "message-lifecycle.json", report)
    result = generate_scenario_harnesses(ScenarioHarnessInput(priorArtifacts=[art]))
    msg = [s for s in result.scenarios if s.sourcePhase == "message-lifecycle"]
    assert [s.severity for s in msg] == ["critical", "high"]


def test_real_producer_report_has_no_mixed_case_severities(tmp_path):
    # The same run mixed message-lifecycle's "High"/"Critical" with vm-diff's
    # risk-banded "high"/"medium", so one report carried both spellings of a
    # band. Every emitted severity must be lower case. (#2497)
    from audit_core.models import MessageLifecycleInput
    from audit_core.phases.p2_threat_modeling.message_lifecycle_analysis import (
        analyze_message_lifecycle,
    )
    from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
        build_vm_semantic_diff_from_names,
    )

    ml = analyze_message_lifecycle(
        MessageLifecycleInput(nonceSemantics="monotonic", guidSemantics="keccak"))
    arts = [
        _write(tmp_path / "message-lifecycle.json", ml),
        _write(tmp_path / "vm-semantic-diff.json",
               build_vm_semantic_diff_from_names("evm", "solana")),
    ]
    result = generate_scenario_harnesses(ScenarioHarnessInput(priorArtifacts=arts))
    assert result.scenarios
    assert all(s.severity == s.severity.lower() for s in result.scenarios)
    # the producer's Critical edge cases must survive as a critical band
    assert any(s.severity == "critical" for s in result.scenarios)


def test_vm_diff_assertions_use_producer_test_ideas(tmp_path):
    # `SemanticMismatch.testIdeas` is the producer's own concrete test list; it
    # was dropped and p5 got only the generic "Verify consistent behavior across
    # VMs" line, so the harness never said what to assert. (#2502)
    report = VmSemanticDiffReport(mismatches=[
        SemanticMismatch(
            id="M-2",
            difference="u128 saturating vs uint256 wrapping",
            impact="silent value loss",
            riskScore=0.9,
            testIdeas=["Fuzz u128 boundary values on both VMs",
                       "Assert saturating add reverts on the EVM side"],
        ),
    ])
    art = _write(tmp_path / "vm-semantic-diff.json", report)
    result = generate_scenario_harnesses(ScenarioHarnessInput(priorArtifacts=[art]))
    vm = next(s for s in result.scenarios if s.sourcePhase == "vm-semantic-diff")
    assert "Fuzz u128 boundary values on both VMs" in vm.assertionSteps
    assert "Assert saturating add reverts on the EVM side" in vm.assertionSteps
    # the generic placeholder is replaced, not merely padded
    assert not any(a.startswith("Verify consistent behavior") for a in vm.assertionSteps)
    # the impact assertion still rides along
    assert any("silent value loss" in a for a in vm.assertionSteps)


def test_vm_diff_without_test_ideas_keeps_generic_assertion(tmp_path):
    # A mismatch with no testIdeas must still assert something — withholding
    # the list must not leave the harness with an empty assertion set. (#2502)
    art = _write(tmp_path / "vm-semantic-diff.json", _vm_diff_report())
    result = generate_scenario_harnesses(ScenarioHarnessInput(priorArtifacts=[art]))
    vm = next(s for s in result.scenarios if s.sourcePhase == "vm-semantic-diff")
    assert any(a.startswith("Verify consistent behavior") for a in vm.assertionSteps)


def test_non_object_json_artifact_degrades_instead_of_crashing(tmp_path):
    # A syntactically valid JSON file whose top level is an array (a raw
    # analyzer dump passed to --prior-artifacts) was handed to the generators
    # as-is and `art.get(...)` aborted the whole phase with an AttributeError,
    # losing every harness from the artifacts alongside it. (#2553)
    bad = tmp_path / "findings.json"
    bad.write_text(json.dumps([{"id": "x"}]))
    scalar = tmp_path / "scalar.json"
    scalar.write_text(json.dumps("just a string"))
    good = _write(tmp_path / "vm-semantic-diff.json", _vm_diff_report())
    inp = ScenarioHarnessInput(priorArtifacts=[str(bad), str(scalar), good])
    result = generate_scenario_harnesses(inp)
    # the unusable artifacts are skipped; the usable one still generates
    vm = [s for s in result.scenarios if s.sourcePhase == "vm-semantic-diff"]
    assert len(vm) == 1
    assert vm[0].sourceArtifact == "M-1"


def test_only_non_object_artifacts_yields_empty_report(tmp_path):
    # Degrading must not manufacture harnesses either — an unusable artifact
    # reads as "nothing generated", never as a clean run with content. (#2553)
    bad = tmp_path / "raw.json"
    bad.write_text(json.dumps([1, 2, 3]))
    result = generate_scenario_harnesses(
        ScenarioHarnessInput(priorArtifacts=[str(bad)]))
    assert result.scenarios == []
    assert "0 harness scenario(s) from 0 artifact(s)" in result.summary


# ── #3659: a non-diagnostic zero that deleted the p5 seeded-fuzzing lane ────


def test_zero_scenarios_from_an_empty_p2_dir_is_reported_as_a_skip(tmp_path):
    """The generator globs whatever p2 artifacts exist, declares no upstream
    precondition, and reported a bare `0` with empty notes and no
    skippedReason. Run before the p2 producers it consumes -- an INTRA-phase
    dependency the phase-order gate does not model -- it emitted a clean-looking
    zero and the p5 seeded-fuzzing lane it feeds silently never existed. Re-run
    against the finished directory the same code yields 40 scenarios. (#3659)"""
    from audit_core.models import ScenarioHarnessInput
    from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
        generate_scenario_harnesses,
    )

    inp = ScenarioHarnessInput(
        protocol="", framework="", priorArtifacts=[], focusCategories=[],
        notes="")
    r = generate_scenario_harnesses(inp, output_dir=tmp_path)
    assert not r.scenarios
    assert r.skippedReason
    assert "zero BY ABSENCE" in r.skippedReason
    assert r.degraded is True


def test_every_generator_is_accounted_for(tmp_path):
    """`0 scenarios because 6 of 8 inputs were absent` is a different statement
    from `0 scenarios`, and which generator found nothing was never recorded."""
    from audit_core.models import ScenarioHarnessInput
    from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
        _GENERATORS,
        generate_scenario_harnesses,
    )

    inp = ScenarioHarnessInput(
        protocol="", framework="", priorArtifacts=[], focusCategories=[],
        notes="")
    r = generate_scenario_harnesses(inp, output_dir=tmp_path)
    assert len(r.byGenerator) == len(_GENERATORS)
    assert all(row["scenarios"] == 0 for row in r.byGenerator)
    assert all(row["generator"] for row in r.byGenerator)
