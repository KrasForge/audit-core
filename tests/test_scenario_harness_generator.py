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
    LivenessScenario,
    MisuseScenario,
    OAppIntegrationReport,
    RecoveryPath,
    ScenarioHarnessInput,
    SuspiciousTransition,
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
